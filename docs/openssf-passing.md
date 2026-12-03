# OpenSSF Best Practices Passing assessment

The public [project record](https://www.bestpractices.dev/en/projects/17453/) was at **48% Passing** when reassessed on 2026-12-03 (32 `Met`, 1 `N/A`, 33 unanswered, one `Unmet`). The separate OSPS Baseline Level 1 score was 0%; this assessment concerns Passing only.

This audit covers all 67 [Passing criteria](https://www.bestpractices.dev/en/criteria/0), with 24 new answer proposals. The repository file does not change the badge record. Verify the `main` evidence links and the hosted checks before applying proposals. No projected score is assumed.

## Release and maintainer gates

- On the exact merged candidate SHA, require the [hosted CI run](https://github.com/Scetrov/pqping/actions/workflows/ci.yml) to pass, including native integration, race, AddressSanitizer, warnings, vet and reachable Go dependency checks. Recheck public advisories and the source-history secret scan if the release tree changes.
- Review and approve that exact commit before creating a **signed** annotated `v0.1.0` tag. Publish the notes from [CHANGELOG.md](../CHANGELOG.md) on the GitHub release page over HTTPS. Verify the tag, release page, and source links before updating `release_notes` and the version criteria. Do not count a candidate or planned tag as shipped.
- Attest to secure design knowledge, knowledge of common errors, and ongoing maintenance in BadgeApp. Zero items in a public tracker is not evidence of a calculated response rate. Check other intake channels and ask OpenSSF how to handle mandatory `report_responses` if there were no eligible reports. The maintainer did confirm that no vulnerability reports were received in the previous six months, so `vulnerability_report_response` can be proposed as `N/A`.

## Candidate verification

- Replayed [CI](../.github/workflows/ci.yml) using Go 1.26.11 on Linux/amd64 and libssh 0.12.2 freshly rebuilt from the pinned upstream tarball. HTTPS-only and native tests, Go vet, race and AddressSanitizer passed. The ASan configuration instruments the project's cgo bridge; it does not claim to instrument the separately built dependency. The shell scripts in the workflow passed `bash -n` and ShellCheck.
- Native Go tests hit **204/262 Go coverage blocks** and **81.7% of Go statements**. This is not a branch-edge or dependency coverage measurement. Unit and loopback tests exercise URI validation, strict and diagnostic transport, identity policy, deadlines, verdicts and output. The child executable in CLI integration tests is not included in the Go test coverage figure.
- `govulncheck` v1.10.0 reported no reachable Go vulnerabilities. The public [pqping advisory page](https://github.com/Scetrov/pqping/security/advisories) had no published advisories; the native dependency was reviewed against [libssh's security release](https://www.libssh.org/2026/07/28/libssh-0-12-2-security-release/). The Go analysis does **not** scan libssh, the OS or all possible deployment configurations.
- Trivy 0.71.0 secret scanning found no credentials in the three public `main` history snapshots or the evaluated candidate tree. This is dated scanner evidence, not proof that every possible secret pattern is detectable.

## Cryptographic scope

- [TLS](../tls.go) is restricted to [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), without session resumption, and it preserves Go's trusted-chain and hostname checks. Strict uses the [TLS ECDHE–ML-KEM hybrid](https://www.rfc-editor.org/rfc/rfc10024); diagnostic uses Go's default ephemeral groups, including published classical groups and public [ML-KEM specifications](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/). A chain must satisfy the RSA and elliptic-curve key floor in addition to normal identity validation.
- [SSH](../ssh_libssh.go) uses [SSH transport](https://www.rfc-editor.org/rfc/rfc4253), strict [SSH ML-KEM hybrid](https://www.rfc-editor.org/rfc/rfc10042), and libssh 0.12.2's diagnostic defaults: published ephemeral curve25519/ECDH, SHA-2 DH, and hybrid profiles, including [sntrup761–X25519](https://datatracker.ietf.org/doc/draft-ietf-sshm-ntruprime-ssh/). In the reviewed build, DH group exchange is at least 2048 bits, and the application rejects undersized RSA host and host-CA keys. Both attempts exclude CBC and standalone SHA-1 MACs and reject SHA-1 certificate signatures. Hashed `known_hosts` lookup uses the OpenSSH format; that lookup is not a transport MAC or a signature.
- Neither backend delegates randomness to an application-provided generator. [Go TLS uses `crypto/rand` by default](https://pkg.go.dev/crypto/tls#Config); libssh's OpenSSL provider uses [OpenSSL RAND](https://docs.openssl.org/3.5/man3/RAND_bytes/). Review the dependency defaults again when changing the toolchain or native provider.

## Criteria

| Criterion | Live answer at assessment | Evidence or remaining action |
| --- | --- | --- |
| [`build`](https://www.bestpractices.dev/en/criteria/0#0.build) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`build_common_tools`](https://www.bestpractices.dev/en/criteria/0#0.build_common_tools) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`build_floss_tools`](https://www.bestpractices.dev/en/criteria/0#0.build_floss_tools) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`contribution`](https://www.bestpractices.dev/en/criteria/0#0.contribution) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`contribution_requirements`](https://www.bestpractices.dev/en/criteria/0#0.contribution_requirements) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`crypto_call`](https://www.bestpractices.dev/en/criteria/0#0.crypto_call) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`crypto_floss`](https://www.bestpractices.dev/en/criteria/0#0.crypto_floss) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`crypto_keylength`](https://www.bestpractices.dev/en/criteria/0#0.crypto_keylength) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`crypto_password_storage`](https://www.bestpractices.dev/en/criteria/0#0.crypto_password_storage) | `N/A` | Already answered in BadgeApp; no change proposed. |
| [`crypto_pfs`](https://www.bestpractices.dev/en/criteria/0#0.crypto_pfs) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`crypto_published`](https://www.bestpractices.dev/en/criteria/0#0.crypto_published) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`crypto_random`](https://www.bestpractices.dev/en/criteria/0#0.crypto_random) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`crypto_weaknesses`](https://www.bestpractices.dev/en/criteria/0#0.crypto_weaknesses) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`crypto_working`](https://www.bestpractices.dev/en/criteria/0#0.crypto_working) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`delivery_mitm`](https://www.bestpractices.dev/en/criteria/0#0.delivery_mitm) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`delivery_unsigned`](https://www.bestpractices.dev/en/criteria/0#0.delivery_unsigned) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`description_good`](https://www.bestpractices.dev/en/criteria/0#0.description_good) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`discussion`](https://www.bestpractices.dev/en/criteria/0#0.discussion) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`documentation_basics`](https://www.bestpractices.dev/en/criteria/0#0.documentation_basics) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`documentation_interface`](https://www.bestpractices.dev/en/criteria/0#0.documentation_interface) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`dynamic_analysis`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`dynamic_analysis_enable_assertions`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_enable_assertions) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`dynamic_analysis_fixed`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_fixed) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`dynamic_analysis_unsafe`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_unsafe) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`english`](https://www.bestpractices.dev/en/criteria/0#0.english) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`enhancement_responses`](https://www.bestpractices.dev/en/criteria/0#0.enhancement_responses) | `?` | No public issues were filed in the assessed history. Confirm any other intake channels and how BadgeApp treats a project with no eligible enhancements; do not claim a measured response rate. |
| [`floss_license`](https://www.bestpractices.dev/en/criteria/0#0.floss_license) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`floss_license_osi`](https://www.bestpractices.dev/en/criteria/0#0.floss_license_osi) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`interact`](https://www.bestpractices.dev/en/criteria/0#0.interact) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`know_common_errors`](https://www.bestpractices.dev/en/criteria/0#0.know_common_errors) | `?` | Primary developer must attest to relevant vulnerability types and mitigations; a code audit cannot supply this attestation. |
| [`know_secure_design`](https://www.bestpractices.dev/en/criteria/0#0.know_secure_design) | `?` | Primary developer must attest to the official secure-design requirements. |
| [`license_location`](https://www.bestpractices.dev/en/criteria/0#0.license_location) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`maintained`](https://www.bestpractices.dev/en/criteria/0#0.maintained) | `?` | Maintainer to review the recent merged work and attest that the project is maintained and responds to significant reports. |
| [`no_leaked_credentials`](https://www.bestpractices.dev/en/criteria/0#0.no_leaked_credentials) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`release_notes`](https://www.bestpractices.dev/en/criteria/0#0.release_notes) | `Unmet` | Publish human-readable notes with the signed v0.1.0 release. A draft changelog is not a published release. |
| [`release_notes_vulns`](https://www.bestpractices.dev/en/criteria/0#0.release_notes_vulns) | `?` | Propose `N/A`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`repo_distributed`](https://www.bestpractices.dev/en/criteria/0#0.repo_distributed) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`repo_interim`](https://www.bestpractices.dev/en/criteria/0#0.repo_interim) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`repo_public`](https://www.bestpractices.dev/en/criteria/0#0.repo_public) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`repo_track`](https://www.bestpractices.dev/en/criteria/0#0.repo_track) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`report_archive`](https://www.bestpractices.dev/en/criteria/0#0.report_archive) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`report_process`](https://www.bestpractices.dev/en/criteria/0#0.report_process) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`report_responses`](https://www.bestpractices.dev/en/criteria/0#0.report_responses) | `?` | No public bug reports exist in the assessed history. The criterion is mandatory and has no N/A option. Check other intake channels or ask OpenSSF how to answer with no eligible reports; do not create a report for scoring. |
| [`report_tracker`](https://www.bestpractices.dev/en/criteria/0#0.report_tracker) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`sites_https`](https://www.bestpractices.dev/en/criteria/0#0.sites_https) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`static_analysis`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`static_analysis_common_vulnerabilities`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_common_vulnerabilities) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`static_analysis_fixed`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_fixed) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`static_analysis_often`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_often) | `?` | Propose `Unmet`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`test`](https://www.bestpractices.dev/en/criteria/0#0.test) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`test_continuous_integration`](https://www.bestpractices.dev/en/criteria/0#0.test_continuous_integration) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`test_invocation`](https://www.bestpractices.dev/en/criteria/0#0.test_invocation) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`test_most`](https://www.bestpractices.dev/en/criteria/0#0.test_most) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`test_policy`](https://www.bestpractices.dev/en/criteria/0#0.test_policy) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`tests_are_added`](https://www.bestpractices.dev/en/criteria/0#0.tests_are_added) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`tests_documented_added`](https://www.bestpractices.dev/en/criteria/0#0.tests_documented_added) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`version_semver`](https://www.bestpractices.dev/en/criteria/0#0.version_semver) | `?` | Verify the published v0.1.0 tag and release before proposing Met. |
| [`version_tags`](https://www.bestpractices.dev/en/criteria/0#0.version_tags) | `?` | Verify the signed public tag resolves to the reviewed release commit. |
| [`version_unique`](https://www.bestpractices.dev/en/criteria/0#0.version_unique) | `?` | Publish and verify the first unique release version. |
| [`vulnerabilities_critical_fixed`](https://www.bestpractices.dev/en/criteria/0#0.vulnerabilities_critical_fixed) | `?` | Review whether there were any critical reports and their disposition. The public advisory search and six-month attestation are not evidence of a historical remediation speed. |
| [`vulnerabilities_fixed_60_days`](https://www.bestpractices.dev/en/criteria/0#0.vulnerabilities_fixed_60_days) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`vulnerability_report_private`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_private) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`vulnerability_report_process`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_process) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`vulnerability_report_response`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_response) | `?` | Propose `N/A`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`warnings`](https://www.bestpractices.dev/en/criteria/0#0.warnings) | `Met` | Already answered in BadgeApp; no change proposed. |
| [`warnings_fixed`](https://www.bestpractices.dev/en/criteria/0#0.warnings_fixed) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
| [`warnings_strict`](https://www.bestpractices.dev/en/criteria/0#0.warnings_strict) | `?` | Propose `Met`; see [`.bestpractices.json`](../.bestpractices.json) for the evidence. |
