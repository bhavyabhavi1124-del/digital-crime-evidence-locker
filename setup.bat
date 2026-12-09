@echo off
setlocal EnableExtensions
pushd "%~dp0"

echo ============================================================
echo  Digital Crime Evidence Protection Locker - Windows Setup
echo ============================================================

set "PYTHON_CMD="
where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    python --version >nul 2>nul
    if %ERRORLEVEL% EQU 0 set "PYTHON_CMD=python"
)

if not defined PYTHON_CMD (
    where py >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        py -3 --version >nul 2>nul
        if %ERRORLEVEL% EQU 0 set "PYTHON_CMD=py -3"
    )
)

if not defined PYTHON_CMD (
    echo [ERROR] Python 3.11+ was not found in PATH.
    echo Please install Python 3.11 or newer and re-run setup.bat.
    popd
    exit /b 1
)

echo [1/5] Using Python command: %PYTHON_CMD%

if not exist ".venv\Scripts\python.exe" (
    echo [2/5] Creating virtual environment in .venv...
    %PYTHON_CMD% -m venv .venv
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Failed to create virtual environment.
        popd
        exit /b 1
    )
) else (
    echo [2/5] Existing .venv detected. Preserving virtual environment.
)

call ".venv\Scripts\activate.bat"
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Failed to activate .venv.
    popd
    exit /b 1
)

echo [3/5] Upgrading pip and installing dependencies from requirements.txt...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Failed to upgrade pip.
    popd
    exit /b 1
)

".venv\Scripts\python.exe" -m pip install -r requirements.txt
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Failed to install dependencies from requirements.txt.
    popd
    exit /b 1
)

echo [4/5] Checking .env configuration...
if not exist ".env" (
    echo.
    echo [ACTION REQUIRED] .env file not found in project root.
    echo This setup script will NOT overwrite or fabricate secrets automatically.
    echo Please follow these steps:
    echo   1. Copy .env.example to .env:   copy .env.example .env
    echo   2. Generate a SECRET_KEY:       .venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex^(32^))"
    echo   3. Paste the generated key into SECRET_KEY= inside .env
    echo   4. Re-run setup.bat to apply database migrations.
    popd
    exit /b 1
)

echo [5/5] Running database migrations ^(preserving any existing database^)...
set "FLASK_APP=run.py"
".venv\Scripts\python.exe" scripts\init_db.py
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Database initialization/migration failed. Verify SECRET_KEY and DATABASE_URL in .env.
    popd
    exit /b 1
)

".venv\Scripts\python.exe" -m flask db upgrade
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Flask-Migrate upgrade failed.
    popd
    exit /b 1
)

echo.
echo [SUCCESS] Setup complete!
echo Next steps:
echo   - Create an admin account ^(if none exists^): .venv\Scripts\python.exe scripts\create_admin.py
echo   - Start the Waitress production server:      run.bat
popd
exit /b 0
