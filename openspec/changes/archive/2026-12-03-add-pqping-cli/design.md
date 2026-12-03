## Context

This is a new Go CLI. Its unit of evidence is one fresh, identity-checked transport handshake. The strict offer tests capability; it does not reproduce a browser or enumerate every algorithm supported by a server.

## Goals / Non-Goals

**Goals:** HTTPS and SSH transport checks, a bounded diagnostic retry, truthful algorithm evidence and readable terminal output.

**Non-goals:** PQ signatures as a pass criterion, HTTP requests, SSH login, host-key enrollment, bulk discovery, exhaustive inventory and enterprise risk scoring.

## Decisions

- **Reuse protocol clients, not cryptographic primitives.** Prefer `crypto/tls` and a maintained SSH client. Start the strict policy with TLS 1.3 `X25519MLKEM768` and SSH `mlkem768x25519-sha256`; print the offer so a negative result is not mistaken for rejection of every PQ algorithm. Use normal secure client defaults for diagnostics, not obsolete protocol versions. Verify observed KEX, not just client configuration.
- **Gate SSH backend selection on a transport-only test.** An `x/crypto/ssh` high-level client ordinarily proceeds to user authentication; a host-key callback alone does not prove completed key establishment. Evaluate its public API against a loopback fixture first. If unsuitable, evaluate a maintained client exposing transport completion (e.g. a PQ-capable libssh binding); document native packaging costs and obtain agreement before adopting it. Do not fork the protocol, parse unstable debug logs or weaken the pass criterion to fit a library.
- **Keep the comparison controlled.** Parse a single authority, resolve and dial one address, reuse that address and original hostname for any second connection, with per-attempt deadlines. Never reuse a TLS session. Use platform certificate roots and hostname checks or a read-only SSH known_hosts verifier, including non-default port matching. No credentials or interactive prompts. Ignore web resource components and never print query strings.
- **Separate observations from interpretation.** Record endpoint authority, time, offered KEX, negotiated algorithms, identity outcome and error category per attempt. FAIL needs evidence that the strict offer was incompatible (e.g. explicit no common KEX). TLS alerts are often ambiguous: an otherwise identical TLS 1.3 retry changing only the groups and succeeding with classical KEX can corroborate rejection of the strict offer. A broad default retry alone is not proof of a KEX mismatch. Mark uncertain causes INCONCLUSIVE; never call certificate key type the negotiated signature scheme.
- **Expose diagnostic peer metadata without extra probes.** Use public backend state to report the selected address and non-sensitive evidence such as presented key fingerprints, TLS certificate algorithms and extension signals, and SSH identification and MACs. Keep metadata distinct from negotiated KEX. Mark complete peer advertisements unavailable; do not dump raw packets, certificates, error strings or banner comments.
- **Fit the evidence to the terminal.** Measure uncoloured column widths before styling verdict labels. Use one row per attempt when the table fits; otherwise use a labelled list grouped by attempt and wrap long fields explicitly. Redirected output retains the plain table. Use green/red/amber for PASS/FAIL/INCONCLUSIVE respectively, unless `NO_COLOR` is nonempty. Keep diagnostic evidence neutral and escape control characters from untrusted strings before display.

## Risks / Trade-offs

- Limited policy or changing backend support → report exactly what was offered and surface local limitations separately.
- Load balancers or TLS terminators can obscure origin behavior → label the observed endpoint and time, not the whole service.
- Some clients do not expose every negotiated field → show unavailable values explicitly; never infer them from advertisements.

## Migration Plan

New opt-in executable; no existing data or service migration. Roll back by removing the binary.

## SSH Backend Gate

Selected libssh 0.12.2 via cgo after approval of the native packaging cost and a passing transport-only fixture.

- [Go 1.25 added `tls.ConnectionState.CurveID`](https://go.dev/doc/go1.25#crypto/tls) for observing the negotiated TLS group. The fixture ran with Go 1.27.3; the [Go release history](https://go.dev/doc/devel/release) lists newer security fixes, so this fixture toolchain is not a release recommendation.
- Rejected [`golang.org/x/crypto/ssh` v0.59.0 `NewClientConn`](https://pkg.go.dev/golang.org/x/crypto@v0.59.0/ssh#NewClientConn) as the transport backend. A TCP loopback fixture pinned the generated Ed25519 host key and constrained both peers to `mlkem768x25519-sha256`. The client reported that negotiated KEX and the host-key check succeeded, but the server logged one `none` user-auth request even though the client had no authentication methods configured. A credential-free authentication request still violates the transport-only requirement.
- libssh introduced the required hybrid algorithm in [0.12.0](https://www.libssh.org/2026/02/10/libssh-0-12-0-and-0-11-4-security-releases/); [0.12.2](https://www.libssh.org/2026/07/28/libssh-0-12-2-security-release/) is a security fixup. The local package candidate is 0.11.5, so the fixture used an isolated 0.12.2 source build with OpenSSL 3.5.9. The archive signature matched libssh's published signing fingerprint `88A228D89B07C2C77D0C780903D5DF8CFDD3E8E7`; SHA-256: `49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f`.
- Against a hybrid-only loopback server, libssh returned successfully from `ssh_connect` and `ssh_get_kex_algo` reported `mlkem768x25519-sha256`. `ssh_session_is_known_server` accepted the pinned Ed25519 key and rejected the empty trust store on a separate run. Both runs left the trust file unchanged and the server observed zero user-auth requests. Packaging requires a C toolchain, PQ-capable libssh per target, and native security updates.
- The loopback revocation regression exposed a separate trust issue: libssh's known-host parser skips `@revoked` markers, so it accepted a key also listed as trusted. Retain libssh for transport and export only the observed server public key. Verify it against the original authority using Go's read-only `x/crypto/ssh/knownhosts` verifier, which honours revocation across both trust files. The Go SSH client is never used for the probe.

## Verification

- Linux/amd64, libssh 0.12.2, OpenSSL 3.5.9: `go test ./...` passed on Go 1.26.11 and 1.27.4. On Go 1.27.4, `go test -race -tags integration ./...`, `go vet ./...`, and `go vet -tags integration ./...` passed. The integration test ran the built CLI against loopback HTTPS hybrid and classical endpoints and SSH hybrid and revoked-key cases.
- `CGO_ENABLED=0 go test ./...` and `CGO_ENABLED=0 go vet ./...` passed. `gofmt`, `go mod tidy -diff`, `go mod verify` and strict OpenSpec validation passed. No CI workflow or pre-commit configuration was present in this checkout.
- Diagnostic metadata follow-up: loopback CLI tests verified TLS and SSH classical fallback output and banner-comment omission. Width and sanitisation tests passed, as did Go 1.27.4 integration tests with `-race`, `go vet -tags integration ./...`, Go 1.26.11 native and HTTPS-only tests, and strict OpenSpec validation.
