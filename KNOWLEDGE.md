# What the advice is based on

Last reviewed: 2026-12-27. Review monthly: this field is moving quickly.

| Topic | What the tool assumes | Source |
|---|---|---|
| Standards | ML-KEM, ML-DSA and SLH-DSA are final; HQC and FN-DSA are still being standardised | [NIST](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| Timeline | Deprecated after 2030, disallowed after 2035; a faster timeline has been announced but not published | [IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), [summary of the 3 December statement](https://www.centraleyes.com/nist-faster-post-quantum-timeline-december-2026/) |
| Strength and hybrids | US national security systems must use the highest levels (CNSA 2.0); elsewhere use the highest your software supports, and hybrids keep classical protection | [Overview](https://ecdsa.com/learn/post-quantum-migration-2026) |
| Chrome | Public chains with a P-256 CA lose default trust on 15 March 2027 | [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) |
| SSH | OpenSSH 10.0 uses a post-quantum key exchange by default | [Overview](https://silastron.com/2026/12/06/can-your-cryptographic-stack-support-post-quantum-cryptography-yet/) |
| TLS defaults | OpenSSL 3.5, Go 1.24, Node 22.20 / 24.5 and Java 27 offer X25519MLKEM768 by default | [Overview](https://dev.to/syed_anzar/post-quantum-cryptography-migration-what-the-december-2026-deadlines-mean-for-your-tls-ssh-and-i8b) |
| Key files | PKCS#12 layout and its password check; a Java keystore stores certificates unencrypted | [RFC 7292](https://www.rfc-editor.org/rfc/rfc7292) |
