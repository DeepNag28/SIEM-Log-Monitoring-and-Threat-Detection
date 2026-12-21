@echo off
setlocal
cd /d "%~dp0"
python -c "import flask" 2>nul
if errorlevel 1 (
 echo Python 3.12 or later and Flask are required. Run python -m pip install -r requirements.txt
 pause
 exit /b 1
)
if "%~1"=="" (
 python app.py --local
) else (
 python app.py --local --eve "%~f1"
)
pause
