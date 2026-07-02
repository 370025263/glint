# Contributing

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

Rules live under `src/glint/rules`. Each rule should include `metadata.glint.kind` as either `issue` or `suspicious`, plus a concrete `metadata.glint.suggestion`.

## Pull Requests

Please include tests for CLI behavior and rule output when changing behavior.
