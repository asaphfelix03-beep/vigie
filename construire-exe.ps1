# Fabrique dist\Vigie.zip : à décompresser, puis double-clic sur Vigie.exe. Python n'est pas nécessaire.
# Un dossier plutôt qu'un fichier unique, qui se décompresserait à chaque lancement (environ 20 s).
# scikit-learn est exclu : l'application n'utilise que les règles.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
& .venv\Scripts\pip install --quiet -e ".[exe]"
& .venv\Scripts\pyinstaller --noconfirm --clean --onedir --windowed --name Vigie `
    --exclude-module sklearn --exclude-module scipy --exclude-module PIL --exclude-module cryptography `
    --exclude-module pytest --exclude-module pandas --exclude-module matplotlib `
    --specpath build --paths src lanceur.py
if ($LASTEXITCODE -ne 0) { exit 1 }
& .venv\Scripts\python -c "import shutil; shutil.make_archive('dist/Vigie', 'zip', 'dist', 'Vigie')"
if ($LASTEXITCODE -ne 0) { exit 1 }
Get-FileHash dist\Vigie.zip -Algorithm SHA256 | Format-List Path, Hash
