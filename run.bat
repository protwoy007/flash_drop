@echo off
setlocal enabledelayedexpansion
title FlashDrop
cd /d "%~dp0"

where node >nul 2>nul
if %errorlevel% neq 0 (
  if exist "%ProgramFiles%\nodejs\node.exe" (
    set "PATH=%ProgramFiles%\nodejs;%PATH%"
  ) else (
    echo Node.js is not installed.
    where winget >nul 2>nul
    if !errorlevel! equ 0 (
      echo Installing Node.js LTS automatically using winget...
      winget install --id OpenJS.NodeJS.LTS -e --accept-package-agreements --accept-source-agreements
      if !errorlevel! neq 0 (
        echo Automatic Node.js installation failed.
        echo Please install Node.js LTS manually from https://nodejs.org/
        pause
        exit /b 1
      )
      set "PATH=%ProgramFiles%\nodejs;%PATH%"
    ) else (
      echo winget was not found. Please install Node.js LTS from https://nodejs.org/
      pause
      exit /b 1
    )
  )
)

where node >nul 2>nul
if %errorlevel% neq 0 (
  echo Node.js was installed, please close this window and double-click run.bat again.
  pause
  exit /b 0
)

set "NEED_INSTALL=0"
if not exist "node_modules\express" set "NEED_INSTALL=1"
if not exist "node_modules\qrcode-generator" set "NEED_INSTALL=1"

if "%NEED_INSTALL%"=="1" (
  echo Installing required packages...
  call npm install --no-audit --no-fund
  if %errorlevel% neq 0 (
    echo Failed to install required packages.
    pause
    exit /b 1
  )
)

echo.
echo Starting FlashDrop...
echo Keep this window open while transferring files or folders.
netsh advfirewall firewall show rule name="FlashDrop Port 3000" >nul 2>nul
if %errorlevel% neq 0 (
  echo.
  echo TIP: If your phone cannot load the page, Windows Firewall may be blocking port 3000.
  echo Click Allow on the Windows Firewall prompt ^(Private networks^), or run as Administrator once:
  echo   netsh advfirewall firewall add rule name="FlashDrop Port 3000" dir=in action=allow protocol=TCP localport=3000
  echo.
)

start "" /b cmd /c "timeout /t 1 /nobreak >nul && start http://localhost:3000"
node server.js
echo.
pause
