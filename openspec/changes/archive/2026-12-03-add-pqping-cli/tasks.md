## 1. Establish client capabilities

- [x] 1.1 Verify supported Go and library versions against upstream documentation; use a loopback SSH fixture to demonstrate observed completed hybrid KEX, verified host identity and zero user-auth requests. Resolve the backend gate in design.md before adopting a dependency.
- [x] 1.2 Set up the Go module and `pqping` entry point with the chosen dependencies and module checksums. Add tested URI validation, authority-only display and default/explicit port handling.

## 2. Probe and classify

- [x] 2.1 Implement strict and diagnostic HTTPS transport handshakes with deadlines, SNI where applicable, hostname/chain validation and negotiated-state extraction. Test hybrid success, classical-only fallback and untrusted certificate with local servers.
- [x] 2.2 Implement strict and diagnostic SSH transport probes using read-only known_hosts verification. Test trusted hybrid, classical-only, unknown, changed and revoked host keys; assert no login, channel creation or trust-store mutation.
- [x] 2.3 Wire strict-first classification and at most one same-target diagnostic attempt. Test local KEX unavailability, timeout, ambiguous TLS alert, confirmed mismatch and separate fallback evidence; assert the diagnostic cannot produce a strict PASS.

## 3. Display and verify

- [x] 3.1 Render an evidence table or width-bounded grouped list with readable verdict labels, terminal-only colour, `NO_COLOR`, sanitised text and explicit unavailable fields. Test both layouts, terminal widths, redirected output and secret omission.
- [x] 3.2 Document invocation, trust prerequisites, offered KEX and example verdicts. Run local end-to-end checks for both URI schemes, `go test ./...`, `go vet ./...` and configured repository checks; record results.
- [x] 3.3 Report non-sensitive metadata from the existing diagnostic attempt, with explicit unavailable advertisements. Verify TLS and SSH output, redaction, and width-bounded rendering.
