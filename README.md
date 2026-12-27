# Quantum Preflight

[quantumpreflight.com](https://quantumpreflight.com)

**Find the encryption you need to replace, before it ships.** Quantum Preflight checks code, keys, libraries and servers for cryptography that quantum computers threaten, along with known flaws, secrets and unsafe settings. It records what is left in a lockfile, stops the build when that changes, and seals the exact code that passed.

A large enough quantum computer could break RSA and elliptic-curve cryptography, which protect most websites, logins and software updates. No one knows when that will happen, but data copied today can be stored and opened later. NIST deprecates those algorithms after 2030 and disallows them after 2035, and on December 3, 2026 it [said a more aggressive timeline is coming](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security).

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 lock --secret-for 10   # writes crypto.lock
npx --yes github:epiphany/quantum-preflight#v0.12.0 check .                # exit 1 stops the release
npx --yes github:epiphany/quantum-preflight#v0.12.0 seal .                 # ties the result to this exact code
```

**Add it to your deployment** with one command, in your project folder:

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 setup
```

It finds what you deploy with and puts the check in front of it. [What it changes](#check-before-you-deploy)

## crypto.lock

Commit it. From then on `check` stops when:

| What happened | What it takes to pass |
|---|---|
| New or additional quantum-vulnerable cryptography | A post-quantum option, or a reason written in the lock |
| A new cryptography library arrived, even inside another package | Update the lock, so a reviewer sees it |
| Post-quantum protection was removed | Put it back, or update the lock |
| A date passed | Replace it, or set `until`, one year ahead at most |
| New ignore marks or ignore patterns | Update the lock, so a reviewer sees it |
| The lock was edited and not signed again (if you use signing) | A signature from someone on your list |

Code that only moves to another file passes, and so does adding post-quantum cryptography. The lock never excuses a secret or something that is broken today.

**How the date is worked out.** `--secret-for 10` says your data must stay secret for ten years. Traffic recorded on the last day a key exchange is allowed has to survive ten more, so the key exchange has to go ten years before the algorithm does. With the NIST dates that is December 31, 2025, which has passed: every classical key exchange stops the build until you replace it or give it an `until` date. Signatures cannot be broken in retrospect, so they keep the later date.

**Which dates.** The default is NIST's 2035. `--dates us-federal` uses the end of 2030 for key exchange and 2031 for signatures, and the [other rulebooks](#compliance) work too. You can also write your own in the `policy` part of the lock.

**An entry**, with the two fields people write:

```json
{
  "file": "src/partner-api.js",
  "use": "Classical key exchange",
  "kind": "exchange",
  "count": 1,
  "reason": "Their gateway has no ML-KEM yet. Ticket 4471.",
  "until": "2027-09-30"
}
```

Run `lock` again after a change. It keeps the reasons already there and leaves new ones blank, and a blank reason stops the build.

### Requiring a person's signature

A coding agent can run `lock` and make up a reason. It cannot sign with a key it does not have. List who may approve changes in `crypto.signers`, one per line, as a name and an SSH public key:

```
alice@example.com ssh-ed25519 AAAA...
```

Ed25519 is itself quantum-vulnerable, so the list gets its own entry in the lock.

Then, after reading the change:

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 sign --key ~/.ssh/id_ed25519   # writes crypto.lock.sig
```

This is only as strong as what surrounds it:

- Use a key that needs a touch (`ssh-keygen -t ed25519-sk`) or a passphrase. An agent running as you can use any key you can use without one.
- Someone who can change `crypto.signers` or the workflow can switch the check off. Require review of both, for example with a `CODEOWNERS` file, and make the job a required check.

### Libraries

Most cryptography is not in your own code. The scan reads your package manager's files and looks for known cryptography libraries, including the ones other packages bring in:

npm, pnpm, Yarn, Bun, pip, Poetry, uv, PDM, Pipenv, Go modules, Cargo, Maven, Gradle, Bundler, Composer and NuGet.

A library on the list can do RSA, elliptic-curve or Diffie-Hellman cryptography. Whether your project uses that part is for you to find out, so libraries do not affect the grade. The list is in [docs/libraries.js](docs/libraries.js), and additions are welcome.

## Compliance

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 comply . --for cnsa-2.0 --secret-for 10 --out pqc-plan
```

This compares your code with a rulebook and lists what is left to do, how to do it for the software you use, by when, and what would prove it.

| `--for` | Rules | Dates for the systems that go first | Everything else |
|---|---|---|---|
| `nist` (default) | NIST IR 8547 | 2035, deprecated after 2030 | 2035 |
| `us-federal` | EO 14412 and OMB M-26-15 | Key exchange 2030, signatures 2031 | 2035 |
| `cnsa-2.0` | NSA CNSA 2.0, highest levels only | 2030 | 2030 |
| `canada` | ITSM.40.001 | 2031 | 2035 |
| `uk` | NCSC timelines | 2031 | 2035 |
| `eu` | EU coordinated roadmap | 2030 | 2035 |
| `australia` | Information Security Manual, highest levels only | 2030 | 2030 |

All dates are the end of the year. Add `--priority rest` for systems that may wait. `lock --dates` takes the same names.

`--out` writes a folder with three files:

- `README.md`: the plan, in order.
- `actions.csv`: each action, with room for an owner, progress and evidence.
- `inventory.csv`: every use found, in the order to move them.

Fill in the CSV files in any spreadsheet program. What you write is kept when you run the command again, and entries that are gone from the code are marked, not deleted.

**It never says you are compliant.** Code is only part of it. The plan also lists what a scan cannot see, such as suppliers, archives, hardware modules and devices with a built-in update key. It is a planning aid, not legal advice. With `--strict` it exits 1 while there is something left to do in the code.

Each change comes with example code for your software, tests to run before you rely on it, and when to go back. It also points out keys worth making stronger now, such as RSA 2048. That is advice only. It does not lower the grade or stop a release.

The plan with owners and evidence, and the advice on what to strengthen, draw on the [PQC Migration Kit](https://github.com/anshug/pqc-migration-kit) by Anshu Gupta. The tests and rollback limits are adapted, shortened and reworded from its PQC Test and Validation Plan, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The kit goes further on the human side, with a vendor questionnaire, contract clauses, a policy and a tabletop exercise.

## Known flaws

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 audit .               # only the packages; or owner/name
npx --yes github:epiphany/quantum-preflight#v0.12.0 check . --advisories  # as part of the check
```

Every package with an exact version is looked up at [OSV.dev](https://osv.dev), which collects the advisories of GitHub, PyPI, Go, Rust and others. **This sends package names and versions there**, private ones included, so it only happens when you ask for it or make a seal. No code, file name or project name is sent.

| What is found | Result |
|---|---|
| A malicious package | Stops, always |
| A critical or high flaw | Stops |
| A moderate flaw, or one with no stated severity, in cryptography | Stops |
| The same in other packages, or any low flaw | Warning |
| A library nobody maintains | Warning |

Post-quantum libraries are checked like the rest. Using the right algorithm does not help when the library leaks the key: `pqc_kyber` does, through the time it takes to divide.

If the lookup fails, the check fails. Behind a company proxy, set `NODE_USE_ENV_PROXY=1` so that Node.js uses it. Packages listed without an exact version are named, not passed over, so commit your lockfile.

**When there is no fix yet**, accept the flaw in `crypto.lock` for up to a year. This does not work for malicious packages:

```json
"accepted": [
  { "id": "GHSA-wj6h-64fc-37mp", "reason": "We only verify signatures. Ticket 4502.", "until": "2027-06-30" }
]
```

## The seal

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 seal .      # runs the check with known flaws; writes preflight.seal if it passes
npx --yes github:epiphany/quantum-preflight#v0.12.0 verify .    # exit 1 if any file changed since
```

`preflight.seal` holds a SHA-384 fingerprint of every file and one for the whole project. Change, add or remove a file and `verify` fails and names it. Files that git ignores are not covered. Without a git folder, everything but `node_modules` is.

**A hash alone does not say who made it.** Anyone who can edit the code can also seal it again. A signature prevents that:

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 keygen seal-key           # a post-quantum ML-DSA key pair; needs Node 24.6 or newer
npx --yes github:epiphany/quantum-preflight#v0.12.0 seal . --key seal-key
npx --yes github:epiphany/quantum-preflight#v0.12.0 verify . --public-key seal-key.pub
```

An SSH key works too: `seal . --key ~/.ssh/id_ed25519`, then `verify . --signers list`, in the [format shown above](#requiring-a-persons-signature). Whoever verifies must get the public key or the list from you, not from the project they are checking.

A seal means this code passed on that day. It does not mean the code is safe, and new flaws keep being found. `verify . --max-age 30` refuses a seal older than 30 days. `seal --offline` leaves out the flaw lookup, and the seal says so.

Seal in your pipeline. Git can change line endings on Windows, and that counts as a change.

### Past versions

A key deleted last year is still in the repository. `history` reads every version of every file git holds:

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 history .          # or owner/name
```

It stops on any secret or openable private key and names the commit that added it. Replace the secret first; rewriting history does not reach copies people already have. Once it is useless, put its ID and a note in `crypto.revoked`:

```
3b18e512dba79e4c8300dd08aeb37f8e728b8dad Revoked in AWS on 2027-01-04
```

In GitHub Actions the checkout needs `fetch-depth: 0`. A partial clone is refused, not half checked.

### Inventory

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 cbom . > cbom.json
```

This writes a cryptography bill of materials in CycloneDX 1.6, with every file and line. The web page can download one too.

## What it does

| | Web page | Command line |
|---|---|---|
| Whole GitHub repository | Public ones | Yes, and local folders |
| Known flaws in packages, and malicious packages | | Yes |
| A compliance plan for your rulebook | | Yes |
| A seal on the code that passed | | Yes |
| Secrets in past versions | | Yes |
| Certificates and public keys | Yes | Yes |
| Binary key files: `.der`, `.cer`, `.p12`, `.pfx`, `.jks` | Yes | Yes |
| SSH public keys | Yes | Yes |
| Server settings and code snippets | Yes | Yes |
| `crypto.lock` and CycloneDX inventory | Download | Yes |
| Live website: post-quantum key exchange and certificate chain | No (browsers can't) | Yes |
| SSH server: offered algorithms | No (browsers can't) | Yes |

Also flags P-256 certificate authorities, which [Chrome plans to stop trusting](https://blog.google/security/keeping-https-connections-safe-in-chrome/) for public websites on March 15, 2027.

## Use it

**In a browser:** open `docs/index.html` through any static web server, or publish the `docs` folder with GitHub Pages. Checking happens on your device. The page can only connect to its own site and GitHub, to download a public repository you ask it to scan. GitHub does not let web pages download a whole repository, so [worker/index.js](worker/index.js) passes it through and keeps nothing. Served without that, the page reads the files from GitHub one by one, which can run into GitHub's limits on a large repository.

```sh
python3 -m http.server -d docs 8000   # then open http://localhost:8000
```

**On the command line** (Node 22 or newer, no dependencies):

```sh
npx github:epiphany/quantum-preflight#v0.12.0 repo owner/name    # a whole GitHub repository
npx github:epiphany/quantum-preflight#v0.12.0 repo .             # the folder you are in
npx github:epiphany/quantum-preflight#v0.12.0 site example.com
npx github:epiphany/quantum-preflight#v0.12.0 ssh host.example.com
npx github:epiphany/quantum-preflight#v0.12.0 file server.crt ~/.ssh/id_ed25519.pub
npx github:epiphany/quantum-preflight#v0.12.0 site example.com --strict   # fail a CI job on confirmed problems
```

**On every push,** add this to a workflow:

```yaml
- uses: actions/checkout@v4
- uses: epiphany/quantum-preflight@v0.12.0
  with:
    strict: 'false'   # 'true' fails the job
    sarif: 'true'     # Security tab; the job needs: security-events: write
```

The repository scan reads the latest version only. Use [`history`](#past-versions) for the rest. It skips dependency and build folders, files over 1 MB and binary files other than keys and certificates. In documentation and lock files it reports only private keys.

Only check servers you run or are allowed to test.

## Check before you deploy

Run `setup` once in your project folder. Add `--print` to see what it would do without changing anything.

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 setup
```

| If you use | What happens |
|---|---|
| npm, pnpm, Yarn or Bun scripts | Your `deploy` script, or else `build`, runs the check first. That covers hosts that run it, such as Vercel and Netlify |
| GitHub Actions | A workflow checks every pull request. Nothing in a workflow that deploys starts until the check passes |
| GitLab CI | A job runs before every other stage |
| CircleCI, Azure Pipelines, Bitbucket, Jenkins, Docker, pre-commit | You get the exact lines to add, and where |

It never overwrites a file it did not write. Look over the changes with `git diff` before you commit them. Run it again after an upgrade to move to the new version. `--fail-on`, `--min-grade` and `--advisories` are carried into everything it writes.

The check itself is one command. Exit code 0 means go, 1 means stop, 2 means it could not run, which should also stop you.

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 check .
```

By default it stops on exposed secrets and things that are broken today. Use `--fail-on quantum` to also stop on quantum-vulnerable cryptography, or `--fail-on secrets` to stop on secrets only. `--min-grade B` also stops when the [grade](#reading-the-results) is lower than B.

To set it up by hand:

**Every git push** (on your own computer):

```sh
npx --yes github:epiphany/quantum-preflight#v0.12.0 install-hook
```

**With [pre-commit](https://pre-commit.com)**, under `repos:` in `.pre-commit-config.yaml`:

```yaml
- repo: https://github.com/epiphany/quantum-preflight
  rev: v0.12.0
  hooks:
    - id: quantum-preflight
```

**npm projects**, in `package.json`, so `npm run deploy` is checked first:

```json
"scripts": { "predeploy": "npx --yes github:epiphany/quantum-preflight#v0.12.0 check ." }
```

**GitHub Actions**, with your deploy job set to `needs: preflight`:

```yaml
preflight:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - uses: epiphany/quantum-preflight@v0.12.0
      with:
        fail-on: broken
        advisories: 'true'   # sends package names and versions to osv.dev
        # seal: 'true'       # also writes preflight.seal when everything passes
        # signers: path/to/list   # only if it is not crypto.signers
```

**GitLab CI**:

```yaml
preflight:
  image: node:22
  stage: test
  script:
    - npx --yes github:epiphany/quantum-preflight#v0.12.0 check .
```

**Where git is not installed**, such as a slim Docker image, use the download address: `npx --yes https://github.com/epiphany/quantum-preflight/archive/refs/tags/v0.12.0.tar.gz check .`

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
- Known cryptography libraries are found by name. It cannot tell which of their algorithms run, and it does not know every library.
- It does not test VPNs or email yet.
- The website scan reads the same files as the command line, in the latest version only.
- It implements no cryptography.

## Project

[Blueprint](PLAN.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
