# My PC setup script - run once in PowerShell on my laptop.
# It checks Python, Git and VS Code, installs what is missing with winget,
# creates the virtual environment and installs my project libraries.
$ErrorActionPreference = "Continue"

function Ensure($cmd, $wingetId, $name) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) {
        Write-Host "$name found."
    } else {
        Write-Host "Installing $name..."
        winget install --id $wingetId -e --accept-source-agreements --accept-package-agreements
    }
}

Ensure python Python.Python.3.12 "Python 3.12"
Ensure git Git.Git "Git"
Ensure code Microsoft.VisualStudioCode "VS Code"

Write-Host "Creating virtual environment..."
python -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\pip install -r requirements.txt

Write-Host ""
Write-Host "Done. Next steps:"
Write-Host "  code .                      (open this folder in VS Code)"
Write-Host "  .venv\Scripts\python src\download_data.py"
Write-Host "  .venv\Scripts\python src\train.py"
Write-Host "  .venv\Scripts\python src\experiments.py"
Write-Host "  .venv\Scripts\streamlit run app.py"
