@echo off
setlocal
pushd "%~dp0"
echo This installs Python packages in .venv and downloads a verified English OCR model.
if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
if not exist ".venv\Scripts\python.exe" goto failed
".venv\Scripts\python.exe" -m pip install --only-binary=:all: "Pillow>=10.4" "numpy>=1.26" "zxing-cpp>=2.3" "tesserocr>=2.8" "pypdf>=5" "matplotlib>=3.8"
if errorlevel 1 goto failed
".venv\Scripts\python.exe" scripts\setup_ocr.py
if errorlevel 1 goto failed
echo Ready. Open forensick.cmd and choose deep mode.
goto done
:failed
echo Setup incomplete. See README.md for optional dependencies.
:done
pause
popd
