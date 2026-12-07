@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import cryptography" >nul 2>&1
if errorlevel 1 (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 goto failed
)
echo SSI Web - pastreaza aceasta fereastra deschisa. Ctrl+C opreste aplicatia.
".venv\Scripts\python.exe" -m isra.web
if errorlevel 1 goto failed
exit /b 0
:failed
echo Aplicatia nu a putut porni. Verifica mesajul de mai sus si daca portul 8765 este liber.
pause
exit /b 1
