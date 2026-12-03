# pqping

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17453/badge)](https://www.bestpractices.dev/projects/17453)

`pqping` checks whether one HTTPS or SSH endpoint can complete an identity-verified transport handshake using the tool's strict post-quantum key exchange (KEX) policy. It does not fetch a page, log in to SSH, or enrol host keys.

Get the source from [GitHub](https://github.com/Scetrov/pqping) and follow the build steps below. File bugs or suggestions in [GitHub Issues](https://github.com/Scetrov/pqping/issues), see [CONTRIBUTING.md](CONTRIBUTING.md) to send changes, and use the [security policy](SECURITY.md) for private vulnerability reports. See the [published releases](https://github.com/Scetrov/pqping/releases) for release notes.

See the [Code of Conduct](CODE_OF_CONDUCT.md) for participation and moderation guidelines and [Accessibility](ACCESSIBILITY.md) for plain-text output and how to report barriers.

## License

`pqping` is licensed under the [Apache License 2.0](LICENSE).

## Build

Use a security-patched Go 1.26 or later toolchain. To build with SSH support on Unix, install a C compiler, `pkg-config`, and libssh 0.12.2 or later built with `mlkem768x25519-sha256` support. Both the libssh development files and the matching runtime library must be discoverable. If installed in a private prefix, point `PKG_CONFIG_PATH` at its `libssh.pc` directory and configure the runtime loader for that prefix. Keep the Go toolchain and native library updated separately.

```sh
go build -o pqping .
```

`CGO_ENABLED=0 go build -o pqping .` builds an HTTPS-only executable; SSH reports `INCONCLUSIVE` (`local policy unavailable`). The native backend was verified on Linux/amd64.

## Use

```sh
./pqping 'https://web.example.net:8443/status?ignored=1'
./pqping 'ssh://shell.example.net'
```

- HTTPS defaults to port 443. It checks the certificate chain against the platform trust roots and verifies the hostname (or IP address) in the URI. The strict offer is TLS 1.3 with `X25519MLKEM768` only. The diagnostic stays on TLS 1.3 and allows Go's default groups, including classical groups. It does not test TLS 1.2.
- SSH defaults to port 22. It reads `$HOME/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts` and checks the observed host key against the original URI hostname. For a non-default port, use the `[hostname]:port` notation in `known_hosts`. Verify the key through a trusted channel before provisioning it. SSH client configuration, proxy commands and credentials are not used. The strict offer is `mlkem768x25519-sha256` only; the diagnostic uses libssh's default KEX policy.
- URI user information is rejected. Paths, queries and fragments are not sent or reported. The diagnostic, when attempted, uses a fresh connection to the same resolved IP and port. DNS lookup and transport attempts each have a five-second budget.

Both attempts reject RSA identity keys shorter than 2048 bits, including keys in TLS trust chains and SSH host certificate authorities. SSH does not offer CBC ciphers or SHA-1 MACs, and does not accept SHA-1 host certificate signatures. The diagnostic still uses the backend's default KEX groups; it does not relax identity or cipher policy.

| Verdict | Exit | Example |
| --- | ---: | --- |
| `PASS` | 0 | Strict KEX completed with an approved hybrid algorithm and a verified peer. A classical signature does not disqualify it. |
| `FAIL` | 1 | The peers had no common strict KEX, or changing only the TLS 1.3 groups allowed verified classical KEX after a strict rejection. This is evidence about the tested offer and path, not a claim about all PQ algorithms. |
| `INCONCLUSIVE` | 3 | Unknown, changed or revoked host key, invalid certificate, timeout, unexplained alert, or unavailable client policy. |

Invalid usage exits 2. Diagnostic evidence is reported separately and never upgrades a strict rejection to PASS. TLS signature schemes are shown as unavailable because the Go TLS client does not expose the negotiated scheme. The table is used when it fits the terminal. Narrow terminals get a grouped list with the same evidence, without wrapped table rows. On colour-capable terminals, headings and field labels are bold in the terminal’s default text colour. Set `NO_COLOR=1` to disable all styling in either layout. Piped and redirected output keeps the same plain-text table with no ANSI escape sequences.

### Additional diagnostic evidence

When a fallback runs, the report includes non-sensitive metadata from that same attempt. HTTPS shows the presented leaf fingerprint, certificate algorithms and validity, plus handshake signals such as a retry request, stapled OCSP and SCTs. SSH shows the server identification (without its free-form comment), presented host-key fingerprint and negotiated MACs. Presented certificate details are not proof of identity; check the identity result separately.

Complete peer algorithm advertisements are unavailable through the backends' public APIs. `pqping` does not infer support from a single negotiated algorithm or make additional connections to enumerate capabilities. It does not dump raw packets, certificates, or peer error text.

## Verify locally

With libssh available:

```sh
go test -mod=readonly ./...
go test -mod=readonly -tags integration ./...
go vet -mod=readonly ./...
```

The integration test builds and runs the executable against loopback HTTPS and SSH fixtures using temporary trust files. It checks hybrid success, classical fallback, revoked SSH identity, and secret omission. The fixtures reject unexpected application data or SSH authentication. The [release checks](.github/workflows/ci.yml) also run Go's race detector, AddressSanitizer for the project’s cgo bridge, and `govulncheck` for reachable Go vulnerabilities.

## Maintainer: releases

See [RELEASING.md](RELEASING.md) for signing version tags, staging attested source files and SHA-256 checksums, and publishing immutable releases.

## Maintainer: initial GitHub publication

Run `scripts/bootstrap-github.sh --dry-run` to see the plan without making GitHub calls. Review the files to publish (including any agent configuration), run the project checks, and create a single signed initial commit on `main`. Publish only after approving that commit for public release:

```sh
scripts/bootstrap-github.sh --apply "$reviewed_sha"
```

Set `reviewed_sha` to the full SHA of the commit you approved. This requires Git and `gh` authenticated as `Scetrov` on `github.com`. It creates public `Scetrov/pqping`, pushes the reviewed commit to `main`, and verifies the repository settings and a ruleset blocking default-branch deletion and force pushes. It does not add a local `origin`. If a step fails after creation, inspect the remote and finish the remaining steps there; do not rerun the bootstrap against the existing repository.

[The Passing assessment](docs/openssf-passing.md) separates evidence from missing controls and maintainer attestations. `.bestpractices.json` proposes answers for the [existing OpenSSF Best Practices project](https://www.bestpractices.dev/projects/17453); it does not change the badge record. Verify the proposed evidence links before submitting answers.
