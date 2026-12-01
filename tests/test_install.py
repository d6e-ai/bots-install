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
def serve(files):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer d6et_example":
                self.send_error(401)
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

    def download(self, files):
        with serve(files) as origin, patch.object(install, "ANCHOR", self.pem):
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
