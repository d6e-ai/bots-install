from contextlib import contextmanager
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

import install


def encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def run(*args, content=None):
    return subprocess.check_output(["/usr/bin/openssl", *args], input=content)


@contextmanager
def serve(files, before=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer d6et_example":
                self.send_error(401)
                return
            if self.headers.get("User-Agent") != install.USER_AGENT:
                self.send_error(403)
                return
            if before is not None and before(self):
                return
            body = files.get(self.path.removeprefix("/bots/api/releases/"))
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.anchor = self.key("anchor")
        self.publisher = self.key("publisher")
        self.pem = run("pkey", "-in", str(self.anchor), "-pubout")
        publisher = run("pkey", "-in", str(self.publisher), "-pubout", "-outform", "DER")[-32:].hex()
        self.bundle = {name: name.encode() for name in install.RELEASE_FILES}
        self.bundle.update({"VERSION": b"v0.38.0\n", "release-keys.pem": self.pem})
        self.payload = json.dumps({"revision": 1, "expires_at": 2_000_000_000, "keys": [publisher]}).encode()
        self.temporary_download = self.directory / "download"
        self.temporary_download.mkdir()

    def key(self, name):
        key = self.directory / name
        run("genpkey", "-algorithm", "ED25519", "-out", str(key))
        return key

    def sign(self, key, content):
        message = self.directory / "message"
        message.write_bytes(content)
        return run("pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(message))

    def files(self):
        sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in self.bundle.items())
        files = {f"{name}?version=v0.38.0": data for name, data in self.bundle.items()}
        files["SHA256SUMS?version=v0.38.0"] = sums.encode()
        files["SHA256SUMS.sig?version=v0.38.0"] = self.sign(self.publisher, sums.encode())
        files["VERSION"] = b"v0.38.0\n"
        files["publishers.json"] = json.dumps({
            "payload": encode(self.payload),
            "signature": encode(self.sign(self.anchor, install.POLICY_DOMAIN + self.payload)),
        }).encode()
        return files

    def download(self, files, before=None):
        with serve(files, before=before) as origin, patch.object(install, "ANCHOR", self.pem):
            return install.download_release(origin, "d6et_example", self.temporary_download)

    def test_delegated_bundle_through_enrollment_endpoint(self):
        data, policy, payload = self.download(self.files())
        self.assertEqual(policy["revision"], 1)
        self.assertEqual(payload, self.payload)
        self.assertEqual((self.temporary_download / "d6e-bots").read_bytes(), self.bundle["d6e-bots"])
        self.assertEqual((self.temporary_download / "publishers.json").read_bytes(), data)

    def test_bad_policy_fails_before_downloading_bundle(self):
        files = self.files()
        envelope = json.loads(files["publishers.json"])
        envelope["payload"] = encode(b"{}")
        files["publishers.json"] = json.dumps(envelope).encode()
        with self.assertRaisesRegex(install.InstallError, "untrusted publisher list"):
            self.download(files)
        self.assertFalse((self.temporary_download / "d6e-bots").exists())

    def test_modified_file_and_missing_signature_fail(self):
        files = self.files()
        files["d6e-bots?version=v0.38.0"] = b"modified fixture"
        with self.assertRaisesRegex(install.InstallError, "checksum mismatch: d6e-bots"):
            self.download(files)
        del files["SHA256SUMS.sig?version=v0.38.0"]
        with self.assertRaisesRegex(install.InstallError, "download SHA256SUMS.sig"):
            self.download(files)

    def test_authorized_publisher_cannot_replace_anchor(self):
        self.bundle["release-keys.pem"] = run("pkey", "-in", str(self.publisher), "-pubout")
        with self.assertRaisesRegex(install.InstallError, "changes the trusted release anchor"):
            self.download(self.files())


    def test_transient_http_and_truncated_response_retry(self):
        outcomes = [503, 200]

        def before(handler):
            if handler.path != "/bots/api/releases/publishers.json" or not outcomes:
                return False
            status = outcomes.pop(0)
            if status == 503:
                handler.send_error(status)
            else:
                handler.send_response(status)
                handler.send_header("Content-Length", "1024")
                handler.end_headers()
                handler.wfile.write(b"partial")
            return True

        with patch.object(install, "time", wraps=install.time) as clock:
            clock.sleep.return_value = None
            _, policy, _ = self.download(self.files(), before=before)
        self.assertEqual(policy["revision"], 1)
        self.assertEqual(clock.sleep.call_count, 2)
        self.assertFalse(outcomes)

    def test_retries_stop_after_three_transient_failures(self):
        calls = []

        def before(handler):
            calls.append(handler.path)
            handler.send_error(503)
            return True

        with patch.object(install.time, "sleep"), self.assertRaisesRegex(install.InstallError, "HTTP 503"):
            self.download(self.files(), before=before)
        self.assertEqual(calls, ["/bots/api/releases/publishers.json"] * 3)

    def test_redirect_and_invalid_token_are_never_retried_or_forwarded(self):
        for status, expected in ((302, "returned a redirect"), (403, "check your Console enrollment token")):
            calls = []

            def before(handler):
                calls.append(handler.path)
                handler.send_response(status)
                handler.send_header("Location", "/unexpected-destination")
                handler.end_headers()
                return True

            with (
                self.subTest(status=status),
                patch.object(install.time, "sleep") as sleep,
                self.assertRaisesRegex(install.InstallError, expected) as failure,
            ):
                self.download(self.files(), before=before)
            self.assertEqual(calls, ["/bots/api/releases/publishers.json"])
            sleep.assert_not_called()
            self.assertNotIn("d6et_example", str(failure.exception))

    def test_already_installed_server_gets_manual_migration_guidance(self):
        (self.directory / "VERSION").write_text("v0.37.0\n")
        with patch.object(install, "RELEASE_STATE", self.directory):
            with self.assertRaisesRegex(install.InstallError, "one-time manual migration"):
                install.check_first_install()


class PrerequisiteTests(unittest.TestCase):
    def setUp(self):
        for target, result in (
            ("os.geteuid", 0),
            ("platform.system", "Linux"),
            ("platform.machine", "x86_64"),
            ("Path.exists", True),
        ):
            object_name, method = target.split(".")
            patcher = patch.object(getattr(install, object_name), method, return_value=result)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_only_supported_distributions(self):
        with patch.object(
            install.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"OpenSSL 3.0.15\n")
        ) as openssl:
            for distro, version in (("debian", "12"), ("debian", "13"), ("ubuntu", "24.04")):
                with (
                    self.subTest(distro=distro, version=version),
                    patch.object(install.platform, "freedesktop_os_release", return_value={
                        "ID": distro, "VERSION_ID": version,
                    }),
                ):
                    install.check_prerequisites()
            with (
                patch.object(install.platform, "freedesktop_os_release", return_value={"ID": "arch"}),
                self.assertRaisesRegex(install.InstallError, "Debian 12/13 or Ubuntu 24.04"),
            ):
                install.check_prerequisites()
        self.assertEqual(openssl.call_count, 3)

    def test_python_and_openssl_minimums(self):
        with patch.object(install.sys, "version_info", (3, 10)), self.assertRaisesRegex(install.InstallError, "Python 3.11"):
            install.check_prerequisites()
        with (
            patch.object(install.platform, "freedesktop_os_release", return_value={"ID": "debian", "VERSION_ID": "12"}),
            patch.object(install.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"OpenSSL 1.1.1\n")),
            self.assertRaisesRegex(install.InstallError, "OpenSSL 3"),
        ):
            install.check_prerequisites()
