# OpenSSF Best Practices Passing assessment

The public [project record](https://www.bestpractices.dev/en/projects/17453/) was at **24% Passing** when assessed on 2026-12-03 (17 `Met`, 49 unanswered, 1 `Unmet`). The separate OSPS Baseline Level 1 score was 0%; this assessment does not cover that standard.

The table covers all 67 [Passing criteria](https://www.bestpractices.dev/en/criteria/0). The badge record is not changed by this repository. “Propose” means the evidence supports a maintainer review, not that BadgeApp has accepted the answer. For new documentation, review the links after merging. No projected badge score is assumed.

## Verify after merge

1. Confirm the hosted [CI workflow runs](https://github.com/Scetrov/pqping/actions/workflows/ci.yml) exercise the HTTPS-only and native SSH tests. Review `.bestpractices.json` against the published evidence before submitting answers. GitHub's repository API already reported private vulnerability reporting enabled; no settings were changed during this assessment.
2. Decide and separately approve the first versioned release, then publish its tag and [release notes](../CHANGELOG.md). Save testing and analysis results for the exact release commit; draft notes are not release evidence.
3. Review security and history attestations with a maintainer. Do not infer response times, remediation history, or default cryptographic settings from policy wording or a strict-handshake test.

## Criteria

| Criterion | Live answer | Evidence or next action |
| --- | --- | --- |
| [`build`](https://www.bestpractices.dev/en/criteria/0#0.build) | `Met` | Go module and documented build; both build variants verified locally. |
| [`build_common_tools`](https://www.bestpractices.dev/en/criteria/0#0.build_common_tools) | `Met` | Go, pkg-config and the C toolchain; see the README build section. |
| [`build_floss_tools`](https://www.bestpractices.dev/en/criteria/0#0.build_floss_tools) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`contribution`](https://www.bestpractices.dev/en/criteria/0#0.contribution) | `Met` | Pull request process now spelled out in the contribution guide. |
| [`contribution_requirements`](https://www.bestpractices.dev/en/criteria/0#0.contribution_requirements) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`crypto_call`](https://www.bestpractices.dev/en/criteria/0#0.crypto_call) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`crypto_floss`](https://www.bestpractices.dev/en/criteria/0#0.crypto_floss) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`crypto_keylength`](https://www.bestpractices.dev/en/criteria/0#0.crypto_keylength) | `?` | Check both backends’ defaults, peer identity keys, and whether smaller keys can be disabled. |
| [`crypto_password_storage`](https://www.bestpractices.dev/en/criteria/0#0.crypto_password_storage) | `?` | Propose `N/A`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`crypto_pfs`](https://www.bestpractices.dev/en/criteria/0#0.crypto_pfs) | `?` | Verify every enabled key-exchange path, including diagnostic defaults, before answering. |
| [`crypto_published`](https://www.bestpractices.dev/en/criteria/0#0.crypto_published) | `?` | Map all enabled transport algorithms, including diagnostic defaults, to public reviewed specifications. |
| [`crypto_random`](https://www.bestpractices.dev/en/criteria/0#0.crypto_random) | `?` | Verify key and nonce generation across both backends. |
| [`crypto_weaknesses`](https://www.bestpractices.dev/en/criteria/0#0.crypto_weaknesses) | `?` | Review diagnostic algorithm defaults separately from the strict KEX offer. |
| [`crypto_working`](https://www.bestpractices.dev/en/criteria/0#0.crypto_working) | `?` | Audit both backends’ enabled algorithms and their use, not just the strict KEX offer. |
| [`delivery_mitm`](https://www.bestpractices.dev/en/criteria/0#0.delivery_mitm) | `Met` | Project source is delivered through the HTTPS GitHub repository. |
| [`delivery_unsigned`](https://www.bestpractices.dev/en/criteria/0#0.delivery_unsigned) | `?` | Verify checksum handling for each publication path before claiming this for releases. |
| [`description_good`](https://www.bestpractices.dev/en/criteria/0#0.description_good) | `Met` | README introduction describes the CLI and its limits. |
| [`discussion`](https://www.bestpractices.dev/en/criteria/0#0.discussion) | `Met` | Public GitHub Issues and pull requests provide URL-addressable discussion. |
| [`documentation_basics`](https://www.bestpractices.dev/en/criteria/0#0.documentation_basics) | `Met` | README documents build and usage. |
| [`documentation_interface`](https://www.bestpractices.dev/en/criteria/0#0.documentation_interface) | `Met` | README covers inputs, verdicts, exit codes and outputs. |
| [`dynamic_analysis`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis) | `?` | Run and record an applicable dynamic analysis tool on the actual release candidate. |
| [`dynamic_analysis_enable_assertions`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_enable_assertions) | `?` | Identify and verify the assertion-enabled dynamic analysis configuration. |
| [`dynamic_analysis_fixed`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_fixed) | `?` | Review confirmed dynamic analysis findings and remediation evidence. |
| [`dynamic_analysis_unsafe`](https://www.bestpractices.dev/en/criteria/0#0.dynamic_analysis_unsafe) | `?` | Audit the cgo bridge and native code; assess suitable memory-safety instrumentation. |
| [`english`](https://www.bestpractices.dev/en/criteria/0#0.english) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`enhancement_responses`](https://www.bestpractices.dev/en/criteria/0#0.enhancement_responses) | `?` | Review the applicable 2–12 month enhancement history; do not infer a response rate. |
| [`floss_license`](https://www.bestpractices.dev/en/criteria/0#0.floss_license) | `Met` | Apache-2.0 LICENSE is public. |
| [`floss_license_osi`](https://www.bestpractices.dev/en/criteria/0#0.floss_license_osi) | `Met` | Apache-2.0 is OSI approved. |
| [`interact`](https://www.bestpractices.dev/en/criteria/0#0.interact) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`know_common_errors`](https://www.bestpractices.dev/en/criteria/0#0.know_common_errors) | `?` | A primary developer must attest to common security errors and mitigations. |
| [`know_secure_design`](https://www.bestpractices.dev/en/criteria/0#0.know_secure_design) | `?` | A primary developer must attest to the criterion’s secure design knowledge. |
| [`license_location`](https://www.bestpractices.dev/en/criteria/0#0.license_location) | `Met` | LICENSE at repository root. |
| [`maintained`](https://www.bestpractices.dev/en/criteria/0#0.maintained) | `?` | Maintainer to confirm ongoing maintenance; enrollment and one PR do not prove it. |
| [`no_leaked_credentials`](https://www.bestpractices.dev/en/criteria/0#0.no_leaked_credentials) | `?` | Run a dedicated history scan and review any findings before attesting. |
| [`release_notes`](https://www.bestpractices.dev/en/criteria/0#0.release_notes) | `Unmet` | Unreleased notes are drafted; publish human-readable notes with the first release. |
| [`release_notes_vulns`](https://www.bestpractices.dev/en/criteria/0#0.release_notes_vulns) | `?` | At release, check applicability and link any known runtime CVEs fixed in that release. |
| [`repo_distributed`](https://www.bestpractices.dev/en/criteria/0#0.repo_distributed) | `Met` | Uses Git. |
| [`repo_interim`](https://www.bestpractices.dev/en/criteria/0#0.repo_interim) | `?` | Verify development source remains publicly available between actual releases. |
| [`repo_public`](https://www.bestpractices.dev/en/criteria/0#0.repo_public) | `Met` | Public GitHub repository. |
| [`repo_track`](https://www.bestpractices.dev/en/criteria/0#0.repo_track) | `Met` | Git commit records changes, author and time. |
| [`report_archive`](https://www.bestpractices.dev/en/criteria/0#0.report_archive) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`report_process`](https://www.bestpractices.dev/en/criteria/0#0.report_process) | `Met` | Public GitHub Issues, now linked from the README and contribution guide. |
| [`report_responses`](https://www.bestpractices.dev/en/criteria/0#0.report_responses) | `?` | Review the applicable 2–12 month bug-report history; do not infer a response rate. |
| [`report_tracker`](https://www.bestpractices.dev/en/criteria/0#0.report_tracker) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`sites_https`](https://www.bestpractices.dev/en/criteria/0#0.sites_https) | `Met` | Homepage and repository use HTTPS. |
| [`static_analysis`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis) | `?` | Go vet is configured and passes locally; retain analysis evidence for the actual release commit. |
| [`static_analysis_common_vulnerabilities`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_common_vulnerabilities) | `?` | Check whether the selected analyzer’s rules cover common Go/cgo security issues. |
| [`static_analysis_fixed`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_fixed) | `?` | Review confirmed findings and remediation evidence before attesting. |
| [`static_analysis_often`](https://www.bestpractices.dev/en/criteria/0#0.static_analysis_often) | `?` | Verify the hosted workflow and the analysis cadence in practice. |
| [`test`](https://www.bestpractices.dev/en/criteria/0#0.test) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`test_continuous_integration`](https://www.bestpractices.dev/en/criteria/0#0.test_continuous_integration) | `?` | Verify a successful hosted Actions run; configuring a workflow alone is not execution evidence. |
| [`test_invocation`](https://www.bestpractices.dev/en/criteria/0#0.test_invocation) | `Met` | README documents standard `go test` commands. |
| [`test_most`](https://www.bestpractices.dev/en/criteria/0#0.test_most) | `?` | Measure branch and input coverage rather than inferring it from the number of tests. |
| [`test_policy`](https://www.bestpractices.dev/en/criteria/0#0.test_policy) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`tests_are_added`](https://www.bestpractices.dev/en/criteria/0#0.tests_are_added) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`tests_documented_added`](https://www.bestpractices.dev/en/criteria/0#0.tests_documented_added) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`version_semver`](https://www.bestpractices.dev/en/criteria/0#0.version_semver) | `?` | Choose and publish a SemVer tag for the first release. |
| [`version_tags`](https://www.bestpractices.dev/en/criteria/0#0.version_tags) | `?` | Publish and verify a Git tag tied to the release commit. |
| [`version_unique`](https://www.bestpractices.dev/en/criteria/0#0.version_unique) | `?` | Publish the first uniquely versioned release. |
| [`vulnerabilities_critical_fixed`](https://www.bestpractices.dev/en/criteria/0#0.vulnerabilities_critical_fixed) | `?` | Verify report and remediation history; no response-speed claim is made. |
| [`vulnerabilities_fixed_60_days`](https://www.bestpractices.dev/en/criteria/0#0.vulnerabilities_fixed_60_days) | `?` | Review public advisories, dependencies and outstanding findings before attesting. |
| [`vulnerability_report_private`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_private) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`vulnerability_report_process`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_process) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`vulnerability_report_response`](https://www.bestpractices.dev/en/criteria/0#0.vulnerability_report_response) | `?` | Maintainer to review private reporting history; determine applicability without exposing details. |
| [`warnings`](https://www.bestpractices.dev/en/criteria/0#0.warnings) | `?` | Propose `Met`; see the justification in [`.bestpractices.json`](../.bestpractices.json). |
| [`warnings_fixed`](https://www.bestpractices.dev/en/criteria/0#0.warnings_fixed) | `?` | Review the warning history before making a remediation claim. |
| [`warnings_strict`](https://www.bestpractices.dev/en/criteria/0#0.warnings_strict) | `?` | Evaluate the strictest practical compiler and analyzer mode for the Go/cgo builds. |
