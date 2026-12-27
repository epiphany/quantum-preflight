# Changes

A version is published when it reaches main. Each one needs a section here, which becomes its release notes.

## 0.12.0

**Tests that match what was found, and stronger settings for now.**

- Each change in the plan now lists the tests to run before you rely on it, and when to go back. They fit your software: TLS, SSH, certificates or signatures.
- A new step points out keys worth making stronger while the move takes place, such as RSA 2048 and P-256. It is advice, and does not lower the grade.
- New checks: RSA keys made with fewer than 2048 bits stop a release. RSA encryption with PKCS #1 v1.5 padding, and encryption in ECB mode, are warnings.
- The supplier step names the cryptography libraries your project lists.
- The tests are adapted from the PQC Migration Kit by Anshu Gupta, CC BY 4.0.

## 0.11.0

**The website now shows the way out, not only the problems.**

- After a scan, the site lists what to do in order: where it is, what to change, example code for your software, and how to prove it worked. It also names what a scan cannot see.
- Choose the rules to follow, from NIST to CNSA 2.0, and the steps change with them.
- `comply` writes the same examples into its plan. The site and the command line now share one source.
- New steps for Go and Python signatures, and for certificates and key files.

## 0.10.0

**One command adds it to your deployment.**

- `setup` finds your deploy or build script, GitHub Actions and GitLab CI, and puts the check in front of the deployment. For CircleCI, Azure Pipelines, Bitbucket, Jenkins, Docker and pre-commit it prints the exact lines to add.
- Run it again after an upgrade to update what it wrote. `--print` shows the changes without making them.
- Works as a pre-commit hook.
- `check` shows the grade, and `--min-grade` stops below the one you choose. The GitHub Action has a `min-grade` input.
- This project has to earn at least a B from its own check, on every push and before every release.

## 0.9.1

- `comply` no longer prints "by" without a date after an action that has none.
- Fixes keys being called damaged when a line of the key ends in two plus signs, and a crash on oddly padded keys.

## 0.9.0

**It now shows what your rulebook still asks for, and the website scans the whole repository.**

- `comply` compares your code with the rules of NIST, the US government, the NSA, Canada, the UK, the EU or Australia. It lists what to change, how, by when, and what would prove it.
- `comply --out` writes a plan and two spreadsheets. Owners, progress and evidence you add are kept when you run it again.
- It says when a post-quantum algorithm is not on your rulebook's list, for example ML-KEM-768 under CNSA 2.0.
- `lock --dates` accepts every rulebook.
- The website reads every file the command line reads. It used to stop at 300.
- Warns that Windows drops P-256 root certificates on February 23, 2027, before the browsers do.

## 0.8.0

**It now finds flawed libraries, and seals the code that passed.**

- `audit` and `check --advisories` look up every package version at OSV.dev. Malicious packages and serious flaws stop the release. Flaws in cryptography stop it one level sooner, post-quantum libraries included.
- A flaw with no fix can be accepted in `crypto.lock` for up to a year, with a reason. A malicious package cannot.
- `seal` runs the check and, if it passes, writes `preflight.seal`: a SHA-384 fingerprint of every file. `verify` fails after any edit and names the file.
- Seals can be signed with an SSH key, or with ML-DSA, the post-quantum signature. `keygen` makes the key.
- The GitHub Action has two new inputs, `advisories` and `seal`.
- New website design.

Each release now carries the seal of its own code.

## 0.7.0

**It now sees the cryptography your dependencies bring in.** The scan reads the lists your package manager already keeps, finds about 160 known cryptography libraries in them, and records them in `crypto.lock`.

- `check` stops when a new classical cryptography library arrives, even deep inside another package.
- Reads npm, pnpm, Yarn, Bun, pip, Poetry, uv, PDM, Pipenv, Go, Cargo, Maven, Gradle, Bundler, Composer and NuGet files.
- The CycloneDX inventory lists each library with its version and package URL.
- Large lockfiles are read past the usual size limit.

A lock written by 0.6 keeps working. Run `lock` once to add your libraries to it.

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
