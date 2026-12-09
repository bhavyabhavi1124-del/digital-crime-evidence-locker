@echo off
setlocal EnableExtensions
pushd "%~dp0"

echo ============================================================
echo  Digital Crime Evidence Protection Locker - Waitress Server
echo ============================================================

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment ^(.venv^) was not found.
    echo Please run setup.bat first to create .venv and install dependencies.
    popd
    exit /b 1
)

".venv\Scripts\python.exe" -c "import flask, waitress, dotenv, reportlab" >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Required Python dependencies are missing in .venv.
    echo Please run setup.bat to install packages from requirements.txt.
    popd
    exit /b 1
)

if not exist ".env" (
    echo [ERROR] Configuration file .env was not found.
    echo Copy .env.example to .env, set a strong SECRET_KEY, and run setup.bat first.
    popd
    exit /b 1
)

call ".venv\Scripts\activate.bat"
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Could not activate virtual environment .venv.
    popd
    exit /b 1
)

echo Starting Waitress WSGI server ^(local URL printed below^)...
".venv\Scripts\python.exe" wsgi.py
set "EXIT_CODE=%ERRORLEVEL%"
if %EXIT_CODE% NEQ 0 (
    echo [ERROR] Waitress exited with error code %EXIT_CODE%.
)

popd
exit /b %EXIT_CODE%
