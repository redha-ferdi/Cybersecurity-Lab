@echo off
REM pinkred - Redha Ferdi
cd /d "%~dp0"
python src/purple_team.py --output purple-output
if errorlevel 1 (
  echo Execution incomplete. Verifiez les chemins ou choisissez un dossier de sortie nouveau.
) else (
  start "" "purple-output\dashboard.html"
)
pause
