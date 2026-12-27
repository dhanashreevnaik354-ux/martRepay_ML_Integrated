@echo off
setlocal
cd /d "%~dp0"
set "PYTHON=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PYTHON=%~dp0.venv\Scripts\python.exe"
if exist "%USERPROFILE%\anaconda3\python.exe" set "PYTHON=%USERPROFILE%\anaconda3\python.exe"
set "PYTHONPATH=%~dp0.py_deps;%~dp0"
"%PYTHON%" -c "import pandas,numpy,sklearn,joblib,fitz" >nul 2>&1
if errorlevel 1 (
  echo Required ML or PyMuPDF packages are missing in %PYTHON%.
  echo Ensure scikit-learn, pandas, numpy, joblib, and pymupdf are installed.
  pause
  exit /b 1
)
echo Starting SmartRepay application server...
"%PYTHON%" server.py
pause
