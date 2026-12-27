# What the advice is based on

Last reviewed: 2026-12-27. Review monthly: this field is moving quickly.

| Topic | What the tool assumes | Source |
|---|---|---|
| Standards | ML-KEM, ML-DSA and SLH-DSA are final; HQC and FN-DSA are still being standardised | [NIST](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| Timeline | Deprecated after 2030, disallowed after 2035 (final, 27 October 2026) | [IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |
| Faster timeline | On 3 December 2026 NIST asked organisations to accelerate and said earlier dates are coming. When they are published, change `POLICIES` in docs/lock.js | [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) |
| US federal dates | High-value and high-impact systems: key establishment by 31 December 2030, signatures by 31 December 2031 | [EO 14412](https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf), [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) |
| US national security systems | New acquisitions must be CNSA 2.0 compliant from 1 January 2027 unless noted otherwise | [NSA](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf) |
| Card payments | PCI DSS 12.3.3 asks for an inventory of cipher suites and protocols, reviewed at least every 12 months. Read through assessors' summaries, not the standard itself | [Schellman](https://www.schellman.com/blog/pci-compliance/new-cryptographic-pci-dss-v4-requirement) |
| Inventory format | CycloneDX 1.6 cryptographic assets | [CycloneDX](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf) |
| Strength and hybrids | US national security systems must use the highest levels (CNSA 2.0); elsewhere use the highest your software supports, and hybrids keep classical protection | [Overview](https://ecdsa.com/learn/post-quantum-migration-2026) |
| Chrome | Public chains with a P-256 CA lose default trust on 15 March 2027 | [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) |
| SSH | OpenSSH 10.0 uses a post-quantum key exchange by default | [Overview](https://silastron.com/2026/12/06/can-your-cryptographic-stack-support-post-quantum-cryptography-yet/) |
| TLS defaults | OpenSSL 3.5, Go 1.24, Node 22.20 / 24.5 and Java 27 offer X25519MLKEM768 by default | [Overview](https://dev.to/syed_anzar/post-quantum-cryptography-migration-what-the-december-2026-deadlines-mean-for-your-tls-ssh-and-i8b) |
| Known flaws | OSV.dev collects advisories from GitHub, PyPI, Go, Rust and others | [OSV](https://osv.dev) |
| KyberSlash | Some Kyber libraries leak secrets through division timing; `pqc_kyber` has no fixed version | [RUSTSEC-2023-0079](https://rustsec.org/advisories/RUSTSEC-2023-0079.html) |
| Key files | PKCS#12 layout and its password check; a Java keystore stores certificates unencrypted | [RFC 7292](https://www.rfc-editor.org/rfc/rfc7292) |
| CNSA 2.0 list | ML-KEM-1024, ML-DSA-87, LMS and XMSS for software and firmware, AES-256, SHA-384 or SHA-512. No SLH-DSA. Equipment that cannot support it is phased out by 31 December 2030, and use is mandatory by 31 December 2031 | [NSA](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) * |
| Canada | First plan in April 2026, high-priority systems by the end of 2031, the rest by the end of 2035 | [ITSM.40.001](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) * |
| United Kingdom | Plan by 2028, highest priority by 2031, everything by 2035. The guidance gives years, so the tool uses the last day of each | [NCSC](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) * |
| European Union | Start by the end of 2026, high-risk uses by the end of 2030, medium-risk by the end of 2035 | [Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) * |
| Australia | RSA, Diffie-Hellman, ECDH, ECDSA, ML-KEM-768, ML-DSA-65 and SHA-256 are not approved beyond 2030. We could not confirm its position on SLH-DSA, so the tool asks you to check | [ISM](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography) * |
| Windows and P-256 | Windows drops P-256 root certificates on 23 February 2027. Edge, Firefox and Apple follow Chrome's date of 15 March 2027 | [Summary](https://windowsforum.com/news/windows-p-256-root-trust-ends-february-23-2027-as-browsers-prepare-merkle-tree-certificates.458428/) * |
| Certificate lifetime | New public TLS certificates last 100 days at most from 15 March 2027 | [CA/Browser Forum](https://cabforum.org/) * |
| Login tokens | ML-DSA is standardised for JSON Web Tokens | [RFC 9964](https://www.rfc-editor.org/info/rfc9964/) |
| nginx | OpenSSL 3.5 offers the hybrid group by default. The system crypto policy of RHEL 9 and Amazon Linux 2023 leaves it out | [nginx](https://blog.nginx.org/blog/pqc-nginx), [overview](https://www.getpagespeed.com/server-setup/nginx/nginx-post-quantum-cryptography) |

\* Checked through quotations and summaries, not by reading the original document. Read the original before you rely on it for a contract or an audit.

The dates and lists are in [docs/rules.js](docs/rules.js). Several leads came from the [PQC Migration Kit](https://github.com/anshug/pqc-migration-kit) by Anshu Gupta.
