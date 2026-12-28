@echo off
REM pinkred - Redha Ferdi
cd /d "%~dp0"

set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

python src/purple_team.py --output purple-output

if errorlevel 1 (
    echo Execution incomplete.
) else (
    start "" "purple-output\dashboard.html"
)

pause