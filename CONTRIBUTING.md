# Contributing to pqping

Use [GitHub Issues](https://github.com/Scetrov/pqping/issues) for bugs, questions, and enhancement proposals. English reports and comments are welcome. For bugs, include the `pqping` version or commit, operating system, expected and actual behavior, and steps to reproduce. Redact credentials and private endpoint details. For suspected security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

To contribute code, fork the repository, make a focused change, and open a pull request against `main`. Explain what changed, why, and how you verified it. Run `gofmt` on changed Go files and follow the [local verification instructions](README.md#verify-locally). Never commit credentials, private endpoint data, or generated binaries.

Every change that adds or modifies functionality must add or update automated tests for the affected behavior. Include a regression test for bug fixes and cover both success and failure where applicable. Use loopback fixtures rather than public or production endpoints. The CI workflow checks the HTTPS-only and native builds; contributors who cannot run the native tests locally should note that in the PR and check the native CI result.
