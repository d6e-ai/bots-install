# D6E Bots Linux installer

This repository publishes the verifier used to install D6E Bots from the Console.
The Server and guest binaries are served by D6E to holders of a Console enrollment token.

For a fresh x86-64 host running Debian 12/13 or Ubuntu 24.04 with KVM, Python 3.11 or newer, OpenSSL 3 or newer, and Bash:

1. In [D6E Bots Console](https://www.d6e.ai/bots/console), create a Server enrollment token.
2. Download `install.py` from an [official release in this repository](https://github.com/d6e-ai/bots-install/releases).
3. Run it with the token.

```bash
read -rsp 'Console enrollment token: ' D6E_BOTS_ENROLLMENT_TOKEN
printf '\n'
export D6E_BOTS_ENROLLMENT_TOKEN
sudo --preserve-env=D6E_BOTS_ENROLLMENT_TOKEN python3 -I ./install.py \
  --download-origin https://d6e-bots.d6e.workers.dev
unset D6E_BOTS_ENROLLMENT_TOKEN
```

The installer verifies the signed publisher list using the D6E Bots public key
embedded here. It then checks the selected release's signature, version, and
file hashes before running its installer.

## Migrate an existing Server

An operating-system administrator migrates an installation older than v0.38.0 once using the existing updater. Obtain the signed v0.38.0 Linux bundle through the private release distribution and confirm the new signing key's fingerprint through an authenticated D6E operator channel before updating the installed trust anchor.

The v0.38.0 anchor has SSH fingerprint `SHA256:eTBfcOnXCvKRRTXFQZZCPhkwScNrBhH/O5RsuohuF14`. For a PEM file, the SHA-256 of its DER-encoded public key is `7e874c2b2f858b6df0e3f290f5c5bf2c949ef72a45e20cd09afaef03382a20cc`.

From the private directory containing the bundle, confirm the fingerprint, verify the signature, and check every file:

```sh
openssl pkey -pubin -in release-keys.pem -outform DER | sha256sum
openssl pkeyutl -verify -pubin -inkey release-keys.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --check --strict SHA256SUMS
```

Before applying the update, back up the database, the existing release files and anchor, and any Server data your recovery process needs. Let running work finish. Cancel any waiting update and ensure that `d6e-bots-update.service` is idle before pausing `d6e-bots-update.path`.

As root, atomically replace `/usr/local/lib/d6e-bots/release-keys.pem` with the independently verified v0.38.0 public key, owned by root with mode `0644`. Keep the previous key with the backup. Use the already installed updater to verify the privately stored signed release. Proceed only after its dry run succeeds.

```sh
sudo /usr/local/lib/d6e-bots/update-linux-server.py --version v0.38.0 \
  --release-dir /private/v0.38.0 --dry-run
sudo /usr/local/lib/d6e-bots/update-linux-server.py --version v0.38.0 \
  --release-dir /private/v0.38.0
```

Keep signature verification enabled throughout. If verification fails, restore the prior trust anchor before resuming automatic updates. After a successful installation, confirm the recorded version and Server health. Later releases can be installed through the Console.

Run the verifier tests with `python3 -m unittest discover -s tests`.
Official signature-verifying installer for D6E Bots on Linux
