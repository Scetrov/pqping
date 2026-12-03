# Accessibility

`pqping` is a command-line tool. Its verdicts use text (`PASS`, `FAIL`, `INCONCLUSIVE`) and distinct exit codes, so colour is not required to read or automate the result. See the [README](README.md#use) for the exit codes and what each verdict means.

## Reading the output

- Use `NO_COLOR=1 pqping 'https://example.org'` to disable styling in a terminal. Output redirected to a file or pipe is also plain text.
- In an interactive terminal too narrow for the table, the report switches to a grouped list with labelled fields. Resizing the terminal before starting a probe may help if a linear layout is easier to read.
- A diagnostic handshake, when attempted, is described separately from the strict result. Neither its colour nor its success changes the strict verdict.

Terminal and assistive technology behaviour varies. We test plain-text output and narrow layouts, but do not claim conformance with an accessibility standard or compatibility with every screen reader or terminal.

## Reporting an accessibility barrier

Please [open an issue](https://github.com/Scetrov/pqping/issues) with the `pqping` version or commit, your operating system and terminal, relevant assistive technology if you are comfortable sharing it, and what you expected to be able to do. A short redacted example or plain-text description is useful; screenshots are optional. Do not include credentials or private endpoints. If the issue is a security vulnerability, use the [private security reporting process](SECURITY.md) instead.
