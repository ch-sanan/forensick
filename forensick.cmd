@echo off
setlocal
pushd "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "forensick.pyz" gui
) else (
    where py.exe >nul 2>&1
    if errorlevel 1 (
        python "forensick.pyz" gui
    ) else (
        py -3 "forensick.pyz" gui
    )
)
if errorlevel 1 pause
popd
