@echo off
title FlashDrop
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 server.py
  goto :end
)
where python >nul 2>nul
if %errorlevel%==0 (
  python server.py
  goto :end
)
echo Python 3 was not found. Install it from python.org and tick "Add python.exe to PATH".
:end
pause
