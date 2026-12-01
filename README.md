# D6E Bots Linux installer

This repository publishes the verifier used to install D6E Bots from the Console.
The Server and guest binaries are served by D6E to holders of a Console enrollment token.

For a fresh Linux x86-64 host with KVM, Python 3.11 or newer, OpenSSL 3, and Bash:

1. In [D6E Bots Console](https://www.d6e.ai/bots/console), create a Server enrollment token.
2. Download `install.py` from an [official release in this repository](https://github.com/d6e-ai/bots-install/releases).
3. Run it with the token. Use the Console's update screen for an installed Server.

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

Run the verifier tests with `python3 -m unittest discover -s tests`.
Official signature-verifying installer for D6E Bots on Linux
