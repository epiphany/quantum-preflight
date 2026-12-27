# Changes

A version is published when it reaches main. Each one needs a section here, which becomes its release notes.

## 0.6.0

**crypto.lock: a lockfile for your cryptography.** It records the quantum-vulnerable cryptography a project uses, and `check` stops the release when that changes.

- Stops on new quantum-vulnerable cryptography, on post-quantum protection being removed, and on newly hidden findings.
- Works out a date for every key exchange from how long your data must stay secret, and stops when it passes.
- Can require a person's SSH signature on every change to the lock.
- Exports a CycloneDX 1.6 cryptography inventory with `cbom`.
- Finds secrets in every past version of a repository with `history`.
- Reads binary key files: `.der`, `.cer`, `.p12`, `.pfx` and `.jks`. Lists the ones it could not open.
- Reads text saved as UTF-16, which used to be skipped.
- New website, with a date calculator and downloads.

Start with `npx --yes github:epiphany/quantum-preflight#v0.6.0 lock --secret-for 10`

## 0.5.0

- The `check` command, a git hook and pipeline setup.
