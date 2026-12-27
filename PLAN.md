# Quantum Preflight blueprint

## Mission
Help anyone find out whether their encryption is ready for quantum computers, and what to do next, without needing to be a cryptographer.

## The gap
Many post-quantum scanners already exist. Most are built for developers and security teams and report in their language. Several can also fail a build when something new appears. Quantum Preflight adds what they leave out: a date worked out from how long the data matters, a stop when protection is removed or findings are hidden, and a person's signature on every change. It stays private, plain and free.

## Who it helps
| Person | Their question | What they get |
|---|---|---|
| Anyone | Do I need to do anything? | A short, calm checklist |
| Small business | What do I ask my suppliers? | Questions to send |
| Website owner | Is my site ready? | One command, plain result |
| Developer | Where is the old cryptography? | File check and CI exit code |
| Teacher or journalist | How do I explain this? | Simple wording to reuse |

## Design
- `docs/core.js`: one analysis engine shared by the web page and the command line.
- `docs/keyfile.js`: reads binary key files for both. `src/keyfile.js` adds Node's hashing to it.
- `docs/`: static site. No accounts, tracking or uploads. `worker/index.js` passes public repositories through from GitHub and keeps nothing.
- `docs/lock.js`: `crypto.lock` rules and the CycloneDX export. `src/signature.js` signs and verifies with ssh-keygen.
- `docs/libraries.js`: finds known cryptography libraries in dependency lists.
- `src/advisories.js`: looks up known flaws at OSV.dev, only when asked. `src/seal.js` fingerprints, signs and verifies the code that passed, with Node's own cryptography.
- `docs/rules.js`: what each authority asks for, by when. `docs/plan.js` compares a scan with it, and `src/kit.js` writes the plan.
- `docs/tar.js`: reads a repository archive as it downloads, so the web page can scan all of it.
- `src/setup.js`: adds the check to a project's own pipeline and scripts.
- `src/repo.js`: reads every text and key file in a folder or GitHub repository. It never runs anything from it.
- `src/tls.js`: offers one key-exchange group with no key share and reads which group the server asks for. No cryptography is implemented.
- No third-party packages, so there is little to audit.

## Principles
1. Nothing pasted leaves the device.
2. Never ask for a private key.
3. Say what was not checked.
4. No fear, no selling.

## Roadmap
| Phase | Target | Deliverables | Done when |
|---|---|---|---|
| 0.1 First release | Dec 2026 | Web check, repository scan, site check, file check, GitHub Action, tests | Code public, tests passing |
| 0.2 Accuracy | Dec 2026 | Fewer false alarms, grades, SSH check, repository scan on the web, Security-tab results | Code public, tests passing |
| 0.6 Lockfile | Dec 2026 | `crypto.lock`, signatures, binary key files, history scan, CycloneDX export | Code public, tests passing |
| 0.7 Libraries | Dec 2026 | Cryptography libraries in dependency lists, automatic releases | Code public, tests passing |
| 0.8 Flaws and seals | Dec 2026 | Known flaws, sealed releases, new website | Code public, tests passing |
| 0.9 Compliance | Dec 2026 | Rulebooks, a plan with owners and evidence, whole-repository scans on the web | Code public, tests passing |
| 0.10 Setup | Dec 2026 | One command adds the check to a deployment | Code public, tests passing |
| 0.11 Steps | Dec 2026 | The website shows how to migrate, with tested examples | Code public, tests passing |
| 0.12 Tests | Dec 2026 | Matched tests, rollback advice and hardening in the plan | Code public, tests passing |
| 0.13 Reach | Feb 2027 | Public website, one-page guide for small businesses, Chrome-deadline guide | 10 outside users report back |
| 0.14 Specification | Apr 2027 | Lock and seal formats published as a specification | Used in 5 outside repositories |
| 1.0 Trust | Sep 2027 | Outside review of the findings, accessibility audit | Review published |

## Earning recognition
Recognition follows usefulness; it cannot be promised.
- Publish the website before the March 15, 2027 Chrome date, with a short guide on it. That is a concrete reason for people to visit.
- Share it where it helps: local business groups, Canadian and open-source security communities, Show HN, relevant subreddits (following each one's rules).
- Offer it to libraries, schools and small-business associations as a teaching tool.
- Label small first tasks `good first issue`.
- Submit to curated post-quantum lists once there are real users.

## Measures
Outside bug reports, contributors and sites that link to it. Stars matter less. The page has no analytics, by design.

## Risks
| Risk | Response |
|---|---|
| False reassurance | State limits on every screen |
| Wrong or outdated advice | Cite NIST and browser vendors; review each quarter |
| Crowded field | Stay focused on non-experts |
| Misuse of the site check | One server at a time, a few connections, permission notice |
| Maintainer time | Small scope, one tiny pass-through to run |

## Sources
- [NIST post-quantum cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [Canadian Centre for Cyber Security roadmap](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001)
- [Chrome: keeping HTTPS connections safe](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
