# pq-transport-probe Specification

## Purpose
TBD - created by archiving change add-pqping-cli. Update Purpose after archive.
## Requirements
### Requirement: Single bounded transport probe
The command SHALL accept one HTTPS or SSH URI, use its explicit port or default to 443 or 22 respectively, and perform only deadline-bounded transport negotiation. It SHALL reject missing hosts, invalid ports, userinfo and unsupported schemes before dialing. It SHALL NOT send HTTP requests, attempt SSH user authentication, open channels or modify trust stores.

#### Scenario: Probe a web resource
- **WHEN** given `https://example.org:8443/path?token=secret`
- **THEN** target `example.org:8443`, use the hostname for TLS identity verification and omit the path and query from the report.

#### Scenario: Invalid input
- **WHEN** given a URI with embedded credentials or an unsupported scheme
- **THEN** report a usage error without echoing secrets or attempting a connection.

### Requirement: Strict authenticated PQ key exchange
The first handshake SHALL be fresh and offer only supported, explicitly approved PQ or hybrid KEX. PASS SHALL require completed transport key establishment with an observed approved KEX and verified endpoint identity. A classical server signature that meets the identity policy SHALL NOT disqualify a qualifying KEX. Both strict and diagnostic attempts SHALL reject RSA identity keys shorter than 2048 bits, including keys in verified TLS certificate chains and SSH host certificate authorities. SSH SHALL offer only AES-GCM, AES-CTR or ChaCha20-Poly1305 ciphers and SHA-2 standalone MACs. SSH host certificates with legacy SHA-1 signatures SHALL NOT establish a verified identity.

#### Scenario: Hybrid HTTPS with classical authentication
- **WHEN** TLS 1.3 negotiates X25519MLKEM768 with a valid certificate chain and matching hostname
- **THEN** report PASS even if the server uses a classical signature.

#### Scenario: Trusted SSH server
- **WHEN** SSH establishes transport keys using mlkem768x25519-sha256 with a verified known host key
- **THEN** report PASS and disconnect before user authentication.

#### Scenario: Untrusted identity
- **WHEN** certificate verification or the identity key policy fails, or the SSH host key is unknown, changed or revoked (even if also listed as trusted)
- **THEN** report INCONCLUSIVE with the identity error and do not retry with verification disabled.

### Requirement: Diagnostic evidence and verdict
On a strict negotiation rejection the command SHALL attempt at most one fresh diagnostic handshake to the same target using secure settings permitting classical KEX. It SHALL report the attempts separately. FAIL SHALL mean evidence of incompatibility with the tested strict offer, not absence of every PQ algorithm. Ambiguous failures, transport timeouts and local policy unavailability SHALL produce INCONCLUSIVE unless incompatibility has independently been established. A diagnostic success SHALL NOT turn a strict rejection into PASS.

#### Scenario: KEX mismatch with working classical transport
- **WHEN** the strict offer has no common KEX and a diagnostic handshake negotiates classical KEX
- **THEN** report FAIL for the strict offer and list the negotiated diagnostic properties.

#### Scenario: Unexplained rejection
- **WHEN** a generic TLS alert occurs and a diagnostic connection does not establish why
- **THEN** report INCONCLUSIVE and show the diagnostic outcome without asserting a KEX mismatch.

#### Scenario: Additional diagnostic peer evidence
- **WHEN** a diagnostic handshake receives peer metadata through the backend's public API
- **THEN** report non-sensitive metadata separately from negotiated KEX, distinguish presented identity material from verified identity, and mark unavailable peer advertisements without making extra connections.

#### Scenario: Client incapable of strict policy
- **WHEN** the local backend cannot offer an approved KEX
- **THEN** report INCONCLUSIVE with the local limitation rather than blaming the endpoint.

### Requirement: Accessible evidence display
The command SHALL display evidence distinguishing strict and diagnostic results, with authority, timestamp and strict offer in the report. It SHALL use a table when it fits the terminal width and a labelled list grouped by attempt otherwise, without relying on terminal line wrapping. It SHALL label observed protocol, KEX, cipher, identity and server signature or host-key algorithm where exposed; unobserved fields SHALL be marked unavailable, not presented as negotiated. Advertisements, if shown, SHALL be labelled separately. Verdicts SHALL remain readable without colour.

#### Scenario: Interactive display
- **WHEN** output goes to a colour-capable terminal and colour is enabled
- **THEN** show headings and field labels in bold in the terminal's default text colour, and show PASS in green, FAIL in red or INCONCLUSIVE in amber with the literal verdict. Diagnostic values SHALL remain unstyled.

#### Scenario: Plain output
- **WHEN** output is redirected or `NO_COLOR` is nonempty
- **THEN** show the evidence and verdict text without ANSI escape sequences, using the table for redirected output.

#### Scenario: Narrow terminal
- **WHEN** the terminal cannot fit the full table width
- **THEN** show the same evidence as a grouped list, explicitly breaking long fields to fit the terminal.

