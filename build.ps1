$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$Python = if (Test-Path '.\.venv\Scripts\python.exe') { '.\.venv\Scripts\python.exe' } else { (Get-Command python -ErrorAction Stop).Source }
& $Python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
& $Python -m PyInstaller --noconfirm --clean --windowed --name CryptographicKeyAnalyzer --collect-submodules analyzer.parsers --collect-data pyqtgraph --collect-submodules pgpy --collect-submodules jks --exclude-module tkinter --exclude-module matplotlib --exclude-module IPython main.py
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
