param(
    [string]$Python = "py"
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

& $Python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Could not install application dependencies." }

& $Python -m pip install "pyinstaller>=6.20,<7"
if ($LASTEXITCODE -ne 0) { throw "Could not install PyInstaller." }

& $Python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name EncryptionToolkit `
    --icon "assets\encryption-toolkit.ico" `
    --add-data "assets;assets" `
    main.py
if ($LASTEXITCODE -ne 0) { throw "Windows executable build failed." }

Write-Host "Created $PSScriptRoot\dist\EncryptionToolkit.exe"
