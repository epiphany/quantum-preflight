# Quantum Preflight

[quantumpreflight.com](https://quantumpreflight.com)

**Will your locks hold against a quantum computer?** A free, private, plain-language check for encryption that a future quantum computer could break.

A large enough quantum computer could break RSA and elliptic-curve cryptography, which protect most websites, logins and software updates. No one knows when that will happen, but data copied today can be stored and opened later. NIST plans to deprecate those algorithms after 2030 and disallow them after 2035.

## What it does

| | Web page | Command line |
|---|---|---|
| Whole GitHub repository or folder | No | Yes |
| Certificates and public keys | Yes | Yes |
| SSH public keys | Yes | Yes |
| Server settings and code snippets | Yes | Yes |
| Live website: post-quantum key exchange and certificate chain | No (browsers can't) | Yes |
| Plain-language advice for people and small businesses | Yes | |

Also flags P-256 certificate authorities, which [Chrome plans to stop trusting](https://blog.google/security/keeping-https-connections-safe-in-chrome/) for public websites on March 15, 2027.

## Use it

**In a browser:** open `docs/index.html` through any static web server, or publish the `docs` folder with GitHub Pages. Everything runs on your device; the page's security policy blocks it from sending data.

```sh
python3 -m http.server -d docs 8000   # then open http://localhost:8000
```

**On the command line** (Node 20 or newer, no dependencies):

```sh
npx github:epiphany/quantum-preflight repo owner/name    # a whole GitHub repository
npx github:epiphany/quantum-preflight repo .             # the folder you are in
npx github:epiphany/quantum-preflight site example.com
npx github:epiphany/quantum-preflight file server.crt ~/.ssh/id_ed25519.pub
npx github:epiphany/quantum-preflight site example.com --strict   # fail a CI job
```

**On every push,** add this to a workflow:

```yaml
- uses: actions/checkout@v4
- uses: epiphany/quantum-preflight@main
  with:
    strict: 'false'   # 'true' fails the job
```

The repository scan reads the latest version only, not history. It skips dependency and build folders, binary files and files over 1 MB. In documentation and lock files it reports only private keys.

Only check servers you run or are allowed to test.

## Limits

- It looks for cryptography problems only. For other security bugs, also use GitHub's code scanning and Dependabot.
- This is a first check, not an audit. Finding nothing does not prove you are safe.
- Text scanning matches names. It can miss indirect library use and can flag comments.
- It does not test SSH servers, VPNs or email yet.
- It implements no cryptography.

## Project

[Blueprint](PLAN.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
