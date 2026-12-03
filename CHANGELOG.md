# Changelog

## Unreleased — first release candidate

- Add `pqping`, a CLI for checking strict hybrid post-quantum key exchange on identity-verified HTTPS and SSH endpoints without sending application data or attempting SSH authentication.
- Report strict-policy and diagnostic handshake results separately, with exit codes for pass, failure, inconclusive results, and invalid input.
- Support an HTTPS-only build without cgo. Native SSH requires libssh with ML-KEM support and a trusted host key in `known_hosts`.

There is no previous release to upgrade from. These notes are a draft; no version or Git tag has been published.
