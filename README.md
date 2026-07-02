# Glint

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/370025263/glint/badge)](https://scorecard.dev/viewer/?uri=github.com/370025263/glint)

Glint is a small CLI wrapper around Semgrep with an opinionated rule pack for AI coding failure patterns.

The PyPI distribution is `glint-linter`; the installed command is `glint`.

## Install

```bash
pip install glint-linter
```

## Usage

```bash
glint scan .
glint scan . --json
glint scan . --no-suspicious
glint rules
```

Glint reports two finding kinds:

- `ISSUE`: a Semgrep pattern that is specific enough to report as a concrete problem.
- `SUSPICIOUS`: a Semgrep pattern that indicates code worth reviewing.

The first version intentionally skips repository workflow checks such as CI configuration, issue approvals, or pull request policy.

## Documentation

- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Maintainers](MAINTAINERS.md)
- [Security policy](SECURITY.md)

## Security

Please report security issues using the process in [SECURITY.md](SECURITY.md).
