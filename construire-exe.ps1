# Fabrique dist\Vigie.zip : à décompresser, puis double-clic sur Vigie.exe. Python n'est pas nécessaire.
# Un dossier plutôt qu'un fichier unique, qui se décompresserait à chaque lancement (environ 20 s).
# Il faut aussi Rust (cible x86_64-pc-windows-gnu) et LLVM pour llvm-dlltool.
# scikit-learn est exclu : l'application n'utilise que les règles.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
& .venv\Scripts\pip install --quiet -e ".[exe]"
& .venv\Scripts\pyinstaller --noconfirm --clean --onedir --windowed --name Vigie `
    --icon "$PWD\icones\vigie.ico" --add-data "$PWD\src\vigie\icone.png:vigie" `
    --exclude-module sklearn --exclude-module scipy --exclude-module PIL --exclude-module cryptography `
    --exclude-module pytest --exclude-module pandas --exclude-module matplotlib `
    --specpath build --paths src lanceur.py
if ($LASTEXITCODE -ne 0) { exit 1 }
# Le service de protection renforcée (Rust) voyage à côté de Vigie.exe. L'accent du chemin casse ld : cible ailleurs.
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\vigie-target"
$env:CARGO_ENCODED_RUSTFLAGS = "-Cdlltool=$env:ProgramFiles\LLVM\bin\llvm-dlltool.exe"
& cargo build --release --manifest-path service\Cargo.toml
if ($LASTEXITCODE -ne 0) { exit 1 }
Copy-Item "$env:CARGO_TARGET_DIR\release\vigie-service.exe" dist\Vigie\
& .venv\Scripts\python -c "import shutil; shutil.make_archive('dist/Vigie', 'zip', 'dist', 'Vigie')"
if ($LASTEXITCODE -ne 0) { exit 1 }
Get-FileHash dist\Vigie.zip -Algorithm SHA256 | Format-List Path, Hash
