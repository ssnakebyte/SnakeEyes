@echo off
REM Serves the harmless simulated phishing site on http://127.0.0.1:8099/ - scan it from the GUI
REM (tick "Allow private / local targets") or with:  python -m snakeeyes scan http://127.0.0.1:8099/ --allow-private
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" ( echo Run setup.bat first. & pause & exit /b 1 )
call ".venv\Scripts\activate.bat"
python -m snakeeyes lab %*
pause
