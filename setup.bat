@echo off
REM ---------------------------------------------------------------
REM  SnakeEyes - one-time setup for Windows
REM  Creates a virtual environment and installs dependencies. The
REM  headless-browser component (Playwright + Chromium, ~150-280 MB)
REM  is now OPTIONAL and asked about separately, since it is by far
REM  the slowest and heaviest part of setup and SnakeEyes runs fine
REM  without it (static crawling only - most phishing pages don't
REM  need JS rendering anyway; see README "Faster / lighter setup").
REM
REM  Flags:  setup.bat --with-browser   install Chromium without asking
REM          setup.bat --no-browser     skip Chromium without asking
REM ---------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

set WANT_BROWSER=ask
if /I "%~1"=="--with-browser" set WANT_BROWSER=yes
if /I "%~1"=="--no-browser" set WANT_BROWSER=no

where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install the latest Python from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" during installation, then run this file again.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 ( echo Could not create the virtual environment. & pause & exit /b 1 )
)

call ".venv\Scripts\activate.bat"
echo Installing dependencies (this is the quick part, under a minute on a normal connection)...
python -m pip install --upgrade pip --quiet
REM --prefer-binary: always take a pre-built wheel over a source package when both exist, so pip never
REM tries to compile anything locally (the usual cause of a slow or failing Windows install).
pip install --prefer-binary -r requirements.txt
if errorlevel 1 ( echo Dependency installation failed. & pause & exit /b 1 )

if "%WANT_BROWSER%"=="ask" (
  echo.
  echo SnakeEyes can optionally use a headless Chromium browser to render JavaScript-heavy or
  echo cloaked pages. It is a one-time ~150-280 MB download and makes each scan slower and heavier
  echo on CPU/RAM when used. Most phishing pages are plain HTML and don't need it - SnakeEyes falls
  echo back to it automatically only when a page looks JS-only, and otherwise never needs it.
  echo You can add it later at any time by running:  setup.bat --with-browser
  echo.
  set /p BROWSER_ANSWER="Install the headless browser now? [y/N]: "
  if /I "!BROWSER_ANSWER!"=="y" set WANT_BROWSER=yes
)

if "%WANT_BROWSER%"=="yes" (
  echo.
  echo Installing headless Chromium for Playwright...
  python -m playwright install chromium
  if errorlevel 1 (
    echo Chromium install failed - SnakeEyes still works, but only with static crawling.
  ) else (
    echo Chromium installed. Browser mode "auto" ^(the default^) will now render thin/JS-only pages.
  )
) else (
  echo.
  echo Skipping the headless browser. SnakeEyes will do static crawling only, and will say so in
  echo each scan's notes when a page looks like it needs rendering. Add it later with:
  echo   setup.bat --with-browser
)

echo.
echo Setup complete.
echo   GUI:  run_gui.bat
echo   Lab:  run_lab.bat  (harmless simulated phishing site for testing)
echo   Eval: run_eval.bat
pause
