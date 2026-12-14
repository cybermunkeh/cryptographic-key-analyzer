# Contributing

Thanks for improving parser coverage, correctness, accessibility, or documentation.

## Before opening a change

- Use synthetic fixtures only. Never commit production credentials, private keys, real JWTs, customer files, or unredacted logs.
- Include provenance for any format assumptions and a minimal reproducible fixture.
- Parser modules must be content-driven, bounded, and must not read referenced paths or access the network. References remain pending until per-file user approval.
- Report unsupported/encrypted cases honestly. A length or random-looking plot cannot identify an algorithm or prove security.
- Keep the existing desktop architecture and UI.

## Development

Python 3.12 on Windows is the primary tested environment.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Run the application with `start.bat`; build with `powershell -ExecutionPolicy Bypass -File .\build.ps1`. Include test results and note any unsupported platform. CI is advisory until its Windows workflow is enabled on GitHub.

## Pull requests

Explain the user-visible change, security implications, supported-format boundary, and verification performed. Avoid broad claims such as “secure”, “universal”, or “detects weak keys” without a concrete test and scope.

Good first contributions include synthetic fixtures, precise parser support, reproducible bugs, and documentation improvements.
