# Quantum Preflight

[quantumpreflight.com](https://quantumpreflight.com)

**Will your locks hold against a quantum computer?** A free, private, plain-language check for encryption that a future quantum computer could break.

A large enough quantum computer could break RSA and elliptic-curve cryptography, which protect most websites, logins and software updates. No one knows when that will happen, but data copied today can be stored and opened later. NIST's current plan deprecates those algorithms after 2030 and disallows them after 2035, and in December 2026 it said a faster timeline is coming.

## What it does

| | Web page | Command line |
|---|---|---|
| Whole GitHub repository | Public ones | Yes, and local folders |
| Certificates and public keys | Yes | Yes |
| Binary key files: `.der`, `.cer`, `.p12`, `.pfx`, `.jks` | Yes | Yes |
| SSH public keys | Yes | Yes |
| Server settings and code snippets | Yes | Yes |
| Live website: post-quantum key exchange and certificate chain | No (browsers can't) | Yes |
| SSH server: offered algorithms | No (browsers can't) | Yes |
| Plain-language advice for people and small businesses | Yes | |

Also flags P-256 certificate authorities, which [Chrome plans to stop trusting](https://blog.google/security/keeping-https-connections-safe-in-chrome/) for public websites on March 15, 2027.

## Use it

**In a browser:** open `docs/index.html` through any static web server, or publish the `docs` folder with GitHub Pages. Checking happens on your device. The page's security policy only lets it connect to GitHub, to download a repository you ask it to scan.

```sh
python3 -m http.server -d docs 8000   # then open http://localhost:8000
```

**On the command line** (Node 20 or newer, no dependencies):

```sh
npx github:epiphany/quantum-preflight#v0.5.0 repo owner/name    # a whole GitHub repository
npx github:epiphany/quantum-preflight#v0.5.0 repo .             # the folder you are in
npx github:epiphany/quantum-preflight#v0.5.0 site example.com
npx github:epiphany/quantum-preflight#v0.5.0 ssh host.example.com
npx github:epiphany/quantum-preflight#v0.5.0 file server.crt ~/.ssh/id_ed25519.pub
npx github:epiphany/quantum-preflight#v0.5.0 site example.com --strict   # fail a CI job on confirmed problems
```

**On every push,** add this to a workflow:

```yaml
- uses: actions/checkout@v4
- uses: epiphany/quantum-preflight@v0.5.0
  with:
    strict: 'false'   # 'true' fails the job
    sarif: 'true'     # Security tab; the job needs: security-events: write
```

The repository scan reads the latest version only, not history. It skips dependency and build folders, files over 1 MB and binary files other than keys and certificates. In documentation and lock files it reports only private keys.

Only check servers you run or are allowed to test.

## Check before you deploy

Run this in your project folder. Exit code 0 means go, 1 means stop, 2 means the check could not run.

```sh
npx --yes github:epiphany/quantum-preflight#v0.5.0 check .
```

By default it stops on exposed secrets and things that are broken today. Use `--fail-on quantum` to also stop on quantum-vulnerable cryptography, or `--fail-on secrets` to stop on secrets only.

**Every git push** (on your own computer):

```sh
npx --yes github:epiphany/quantum-preflight install-hook
```

**npm projects**, in `package.json`, so `npm run deploy` is checked first:

```json
"scripts": { "predeploy": "npx --yes github:epiphany/quantum-preflight#v0.5.0 check ." }
```

**GitHub Actions**, with your deploy job set to `needs: preflight`:

```yaml
preflight:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - uses: epiphany/quantum-preflight@v0.5.0
      with:
        fail-on: broken
```

**GitLab CI**:

```yaml
preflight:
  image: node:22
  stage: test
  script:
    - npx --yes github:epiphany/quantum-preflight#v0.5.0 check .
```

**Any other host or pipeline**: put the check in front of your build or deploy command with `&&`.

Key files that could not be opened are listed as **Not opened** and do not stop the release by themselves.

Folders such as `node_modules`, `dist` and `build` are skipped. To check built output, name it: `check dist`. A git hook can be bypassed with `--no-verify`, so also run the check in your pipeline.

## Reading the results

| Grade | Meaning |
|---|---|
| A | Post-quantum protection seen, no problems found |
| B | Only possible issues, or issues in test code |
| C | Quantum-vulnerable cryptography in use |
| D | Something outdated or unsafe today |
| F | A secret or private key is exposed |

A finding is marked **possible** when only an algorithm's name appears. Comments are ignored. Test and example folders do not affect the grade or `--strict`, except that they are still listed.

To silence a finding you have checked, put `quantum-preflight-ignore` on that line, or list paths in `.quantumpreflightignore` (`*` and `**` work). Neither hides secrets, private keys that anyone can open, or invisible characters.

## Key files

Binary key files are recognised by their contents, not their names.

| What is found | Result |
|---|---|
| A private key with no password, or an empty one | F: anyone with the file can use it |
| A private key behind a password | Warning in a repository scan, because a copy can be guessed at forever |
| Certificates, including those in a Java keystore | Checked like any other certificate |
| Anything encrypted, too large or in an unknown format | Listed as not opened |

The only password ever tried is an empty one.

## Security and AI-era checks (repository scans)

- Stored API keys, tokens and database passwords (the value is never printed)
- Certificate checking switched off, guessable secrets, risky command and data loading
- Database queries built from variables, downloaded scripts run unchecked
- AI model files and settings that can run code, and agents with safety checks switched off
- Invisible characters and text aimed at instructing AI assistants
- Risky GitHub workflow settings
- Old Go, Node and Java versions that lack post-quantum defaults

These are pattern checks, not a full audit. Also use GitHub code scanning, secret scanning and Dependabot.

When scanning code you do not trust, add `--no-ignore` so the project cannot hide findings from you. See [KNOWLEDGE.md](KNOWLEDGE.md) for the sources behind the advice.

## Limits

- This is a first check, not an audit. Finding nothing does not prove you are safe.
- Text scanning cannot follow indirect library use.
- It does not test VPNs or email yet.
- The website scan reads at most 300 files of up to 300 KB each.
- It implements no cryptography.

## Project

[Blueprint](PLAN.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
