# Changelog

## v0.1.0 — unreleased

- Add `pqping`, a CLI for checking strict hybrid post-quantum key exchange on identity-verified HTTPS and SSH endpoints without sending application data or attempting SSH authentication.
- Report strict-policy and diagnostic handshake results separately, with exit codes for pass, failure, inconclusive results, and invalid input.
- Support an HTTPS-only build without cgo. Native SSH requires libssh with ML-KEM support and a trusted host key in `known_hosts`.
- Reject undersized RSA identity keys in both attempts, including TLS issuers and SSH host certificate authorities. Do not offer SSH CBC ciphers or SHA-1 MACs, or accept SHA-1 SSH host certificate signatures.

There is no previous release to upgrade from. These notes describe the first release candidate; the version is not published until the signed tag and GitHub release exist.
