@echo off
REM pinkred | Redha Ferdi
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
python src/artex_defense.py --open
if errorlevel 1 echo Verification incomplete.
pause
