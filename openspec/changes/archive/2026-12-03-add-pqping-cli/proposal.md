## Why

Teams assessing crypto agility need a quick way to tell whether a particular HTTPS or SSH endpoint can establish a connection using post-quantum key exchange (KEX). The result is evidence about one network path and client policy, not a risk score or a claim about what browsers negotiate by default.

## What Changes

- Introduce `pqping`, a Go command that probes one URI with a strict PQ KEX policy, accepting hybrid classical/PQ KEX.
- Verify the peer and report negotiated transport properties without fetching a page or logging in. On negotiation rejection, make a separate diagnostic connection to explain what worked without upgrading the strict verdict.
- Present PASS, FAIL or INCONCLUSIVE in an accessible, colour-aware terminal table.

## Capabilities

### New Capabilities

- `pq-transport-probe`: Verify PQ KEX capability for an HTTPS or SSH endpoint and display the evidence.

### Modified Capabilities

None.

## Impact

Adds a new Go CLI, protocol dependencies, tests and usage documentation. Operators need normal certificate roots for HTTPS and trusted host keys for SSH. A run initiates at most two transport handshakes; no server changes are required.
