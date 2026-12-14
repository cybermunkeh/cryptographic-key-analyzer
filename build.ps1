$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
& .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --windowed --name CryptographicKeyAnalyzer --collect-submodules analyzer.parsers --collect-data pyqtgraph --collect-submodules pgpy --collect-submodules jks --exclude-module tkinter --exclude-module matplotlib --exclude-module IPython main.py
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
