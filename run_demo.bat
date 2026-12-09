@echo off
setlocal EnableExtensions
pushd "%~dp0"

echo ============================================================
echo  Digital Crime Evidence Protection Locker - DEMO MODE
echo ============================================================

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment ^(.venv^) was not found.
    echo Please run setup.bat first.
    popd
    exit /b 1
)

if not exist ".env" (
    echo [ERROR] .env file not found. Copy .env.example to .env and configure SECRET_KEY first.
    popd
    exit /b 1
)

if not exist "instance\demo_locker.db" (
    echo [INFO] Demo database not found yet. Initializing isolated demo environment...
    ".venv\Scripts\python.exe" scripts\seed_demo_data.py
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Failed to initialize demo environment.
        popd
        exit /b 1
    )
)

set "DATABASE_URL=sqlite:///%~dp0instance\demo_locker.db"
set "DATABASE_URL=%DATABASE_URL:\=/%"
set "EVIDENCE_STORAGE_DIR=%~dp0instance\demo_evidence_locker"
if not defined PORT set "PORT=8000"
if not defined HOST set "HOST=127.0.0.1"

call ".venv\Scripts\activate.bat"
echo Launching Waitress against isolated DEMO database ^(instance\demo_locker.db^)...
".venv\Scripts\python.exe" wsgi.py
popd
exit /b %ERRORLEVEL%
