@echo off
setlocal
set "TOOLS_DIR=%~dp0"
set "WORK_DIR=%TOOLS_DIR:~0,-1%"
set "GUI_PY=%TOOLS_DIR%k360_uploader_gui.py"
set "PY_W=%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"
if exist "%PY_W%" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%PY_W%' -ArgumentList '\"%GUI_PY%\"' -WorkingDirectory '%WORK_DIR%' -Verb RunAs"
    exit /b %errorlevel%
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%TOOLS_DIR%K360_Uploader_GUI.bat' -WorkingDirectory '%WORK_DIR%' -Verb RunAs -WindowStyle Hidden"
exit /b %errorlevel%
