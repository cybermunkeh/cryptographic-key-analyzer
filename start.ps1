$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path '.venv\Scripts\python.exe')) { python -m venv .venv }
& .\.venv\Scripts\python.exe -c 'import PySide6, cryptography, numpy, pyqtgraph, scipy, bcrypt, pgpy, jks, yaml, argon2, asn1crypto'
if ($LASTEXITCODE -ne 0) {
    & .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
}
& .\.venv\Scripts\python.exe main.py @args
exit $LASTEXITCODE
