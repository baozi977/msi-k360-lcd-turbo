@echo off
setlocal
set "TOOLS_DIR=%~dp0"
set "GUI_PY=%TOOLS_DIR%k360_uploader_gui.py"
set "PY_W=%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"
if exist "%PY_W%" (
    start "" "%PY_W%" "%GUI_PY%" %*
    exit /b 0
)
for /f "delims=" %%P in ('where pythonw 2^>nul') do (
    "%%P" -c "import PIL" >nul 2>nul
    if not errorlevel 1 (
        start "" "%%P" "%GUI_PY%" %*
        exit /b 0
    )
)
for /f "delims=" %%P in ('where python 2^>nul') do (
    "%%P" -c "import PIL" >nul 2>nul
    if not errorlevel 1 (
        start "" "%%P" "%GUI_PY%" %*
        exit /b 0
    )
)
echo [ERROR] Python with Pillow (PIL) was not found.
pause
exit /b 1
