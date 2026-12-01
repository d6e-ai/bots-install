#!/usr/bin/env python3
"""Verify and install a D6E Bots Linux bundle using a Console enrollment token."""

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


# The existing D6E Bots release anchor. Downloaded files cannot replace it.
ANCHOR = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAdp+CWRm6uh1EH3NOkm5XsF73L4RQhVHYGnFlVfjU+1E=
-----END PUBLIC KEY-----
"""
DEFAULT_ORIGIN = "https://www.d6e.ai"
TOKEN_ENV = "D6E_BOTS_ENROLLMENT_TOKEN"
POLICY_DOMAIN = b"d6e-bots-release-publishers-v1\n"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
RELEASE_STATE = Path("/usr/local/lib/d6e-bots")
UPDATE_LOCK = Path("/run/d6e-bots-update.lock")
INSTALL_LOCK = Path("/run/d6e-bots-install.lock")
POLICY_FILE = "release-publishers.json"
POLICY_LIMIT = 16 * 1024
SMALL_LIMIT = 64 * 1024
BINARY_LIMIT = 300 * 1024 * 1024
BINARIES = {"d6e-bots", "d6e-bots-guest"}
RELEASE_FILES = BINARIES | {
    "VERSION", "install-linux-server.sh", "update-linux-server.py", "release-keys.pem"
}
VERSION = re.compile(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z.-]+)?")


class InstallError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def origin(value):
    parts = urlsplit(value)
    if not (
        parts.hostname and (parts.scheme == "https" or (
            parts.scheme == "http" and parts.hostname in {"127.0.0.1", "::1", "localhost"}
        ))
        and parts.path in {"", "/"} and parts.username is None and parts.password is None
        and not (parts.query or parts.fragment)
    ):
        raise InstallError("specify an HTTPS service origin")
    return value.rstrip("/")


def lock_file(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600), "rb")


def decode_json_object(data, fields):
    def object_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise InstallError("duplicate fields in publisher list")
        return result

    result = json.loads(data.decode("utf-8"), object_pairs_hook=object_pairs)
    if not isinstance(result, dict) or result.keys() != fields:
        raise InstallError("invalid publisher list fields")
    return result


def base64url(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise InstallError("invalid publisher list encoding")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise InstallError("noncanonical publisher list encoding")
    return decoded


def verifies(directory, key, message_path, signature_path):
    key_path = directory / "verification-key"
    key_path.write_bytes(key)
    result = subprocess.run(
        ["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-rawin",
         "-inkey", str(key_path), "-in", str(message_path), "-sigfile", str(signature_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
    )
    return result.returncode == 0


def publisher_policy(data, directory):
    if not 0 < len(data) <= POLICY_LIMIT:
        raise InstallError("invalid publisher list size")
    envelope = decode_json_object(data, {"payload", "signature"})
    payload = base64url(envelope["payload"])
    signature = base64url(envelope["signature"])
    if len(signature) != 64:
        raise InstallError("invalid publisher list signature")
    message_path = directory / "policy-message"
    signature_path = directory / "policy-signature"
    message_path.write_bytes(POLICY_DOMAIN + payload)
    signature_path.write_bytes(signature)
    if not verifies(directory, ANCHOR, message_path, signature_path):
        raise InstallError("untrusted publisher list signature")
    policy = decode_json_object(payload, {"revision", "expires_at", "keys"})
    keys = policy["keys"]
    if (
        any(type(policy[field]) is not int or not 0 < policy[field] < (1 << 53)
            for field in ("revision", "expires_at"))
        or not isinstance(keys, list)
        or not 0 < len(keys) <= 32
        or any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key) for key in keys)
        or len(set(keys)) != len(keys)
    ):
        raise InstallError("invalid release publisher list")
    return policy, payload


def fetch(opener, source, token, name, target, limit, version=None):
    url = f"{source}/bots/api/releases/{name}"
    if version:
        url += f"?version={version}"
    request = Request(url, headers={"Authorization": f"Bearer {token}", "Cache-Control": "no-cache"})
    size = 0
    try:
        with opener.open(request, timeout=60) as response, target.open("wb") as output:
            while block := response.read(1024 * 1024):
                size += len(block)
                if size > limit:
                    raise InstallError(f"{name} is too large")
                output.write(block)
    except HTTPError as error:
        error.close()
        raise InstallError(f"could not download {name}; check your Console enrollment token") from error
    except (URLError, TimeoutError, OSError) as error:
        raise InstallError(f"could not download {name}; check your Console enrollment token") from error
    if size == 0:
        raise InstallError(f"{name} is empty")


def verify_checksums(directory, policy):
    sums = directory / "SHA256SUMS"
    signature = directory / "SHA256SUMS.sig"
    if signature.stat().st_size != 64:
        raise InstallError("invalid bundle signature")
    for key in policy["keys"]:
        pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(ED25519_SPKI + bytes.fromhex(key))
        pem += b"\n-----END PUBLIC KEY-----\n"
        if verifies(directory, pem, sums, signature):
            break
    else:
        raise InstallError("bundle signature does not match an authorized publisher")

    hashes = {}
    for line in sums.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if not match or match[2] not in RELEASE_FILES or match[2] in hashes:
            raise InstallError("invalid bundle checksum list")
        hashes[match[2]] = match[1]
    if hashes.keys() != RELEASE_FILES:
        raise InstallError("incomplete bundle checksum list")
    return hashes


def download_release(source, token, directory):
    no_redirects = build_opener(NoRedirect())
    policy_file = directory / "publishers.json"
    fetch(no_redirects, source, token, "publishers.json", policy_file, POLICY_LIMIT)
    policy_data = policy_file.read_bytes()
    policy, payload = publisher_policy(policy_data, directory)
    if policy["expires_at"] <= int(time.time()):
        raise InstallError("the release publisher list has expired")
    version_path = directory / "VERSION"
    fetch(no_redirects, source, token, "VERSION", version_path, SMALL_LIMIT)
    version = version_path.read_text(encoding="ascii").strip()
    match = VERSION.fullmatch(version)
    if not match:
        raise InstallError("invalid release version")
    core = tuple(int(field) for field in match.groups()[:3])
    if core < (0, 38, 0) or (core == (0, 38, 0) and match[4] is not None):
        raise InstallError("this installer requires v0.38.0 or newer")
    for name in ("SHA256SUMS", "SHA256SUMS.sig"):
        fetch(no_redirects, source, token, name, directory / name, SMALL_LIMIT, version)
    hashes = verify_checksums(directory, policy)
    for name, expected in hashes.items():
        target = directory / name
        fetch(no_redirects, source, token, name, target, BINARY_LIMIT if name in BINARIES else SMALL_LIMIT, version)
        with target.open("rb") as incoming:
            if hashlib.file_digest(incoming, "sha256").hexdigest() != expected:
                raise InstallError(f"checksum mismatch: {name}")
    if version_path.read_text(encoding="ascii").strip() != version:
        raise InstallError("signed bundle version does not match the requested release")
    if (directory / "release-keys.pem").read_bytes() != ANCHOR:
        raise InstallError("the bundle changes the trusted release anchor")
    return policy_data, policy, payload


def remember_policy(directory, policy_data, policy, payload):
    with lock_file(UPDATE_LOCK) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if policy["expires_at"] <= int(time.time()):
            raise InstallError("the release publisher list has expired")
        RELEASE_STATE.mkdir(mode=0o755, exist_ok=True)
        info = RELEASE_STATE.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise InstallError("invalid release state directory")
        if (RELEASE_STATE / "VERSION").exists():
            raise InstallError("a Server is already installed; update it from the Console")
        installed_anchor = RELEASE_STATE / "release-keys.pem"
        if installed_anchor.exists() and installed_anchor.read_bytes() != ANCHOR:
            raise InstallError("the installed Server has a different release anchor")
        path = RELEASE_STATE / POLICY_FILE
        if path.exists():
            with path.open("rb") as accepted_file:
                accepted, accepted_payload = publisher_policy(accepted_file.read(POLICY_LIMIT + 1), directory)
            if policy["revision"] < accepted["revision"] or (
                policy["revision"] == accepted["revision"] and payload != accepted_payload
            ):
                raise InstallError("the publisher list is older than or conflicts with the installed list")
        fd, name = tempfile.mkstemp(prefix=".release-publishers-", dir=RELEASE_STATE)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(policy_data)
                os.fchmod(output.fileno(), 0o644)
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, path)
            state_fd = os.open(RELEASE_STATE, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(state_fd)
            finally:
                os.close(state_fd)
        finally:
            Path(name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bots-origin", default=DEFAULT_ORIGIN)
    parser.add_argument("--download-origin", default=DEFAULT_ORIGIN)
    parser.add_argument("--name", help="name to show in the Console")
    args = parser.parse_args()
    token = os.environ.pop(TOKEN_ENV, "")
    try:
        if os.geteuid() != 0 or platform.system() != "Linux" or platform.machine() != "x86_64":
            raise InstallError("run with sudo on Linux x86-64")
        if not Path("/dev/kvm").exists():
            raise InstallError("this host needs KVM")
        if not Path("/usr/bin/openssl").is_file():
            raise InstallError("install OpenSSL before running this installer")
        if not re.fullmatch(r"d6et_[A-Za-z0-9_-]+", token):
            raise InstallError(f"provide an enrollment token from the Console in {TOKEN_ENV}")
        bots = origin(args.bots_origin)
        source = origin(args.download_origin)
        with lock_file(INSTALL_LOCK) as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise InstallError("another first installation is already running") from error
            with tempfile.TemporaryDirectory(prefix="d6e-bots-install-") as temporary:
                directory = Path(temporary)
                policy_data, policy, payload = download_release(source, token, directory)
                remember_policy(directory, policy_data, policy, payload)
                for binary in BINARIES:
                    (directory / binary).chmod(0o755)
                command = ["/usr/bin/bash", str(directory / "install-linux-server.sh"),
                           "--server-bin", str(directory / "d6e-bots"),
                           "--guest-agent", str(directory / "d6e-bots-guest"),
                           "--bots-origin", bots]
                if args.name:
                    command.extend(("--name", args.name))
                return subprocess.run(
                    command, cwd=directory, env={**os.environ, TOKEN_ENV: token}, umask=0o022,
                ).returncode
    except (InstallError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"bots-install: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
