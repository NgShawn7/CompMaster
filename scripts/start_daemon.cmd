@echo off
setlocal
set ROOT=%~dp0..
set ENGINE=%ROOT%\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe
set GUARD=%ROOT%\engine\CmGuard\bin\Release\net9.0-windows\CmGuard.exe
if not exist "%ENGINE%" (
    echo [CmDaemon] Building CmEngine Release...
    dotnet build "%ROOT%\engine\CmEngine\CmEngine.csproj" -c Release --nologo
)
if not exist "%GUARD%" (
    echo [CmDaemon] Building CmGuard Release...
    dotnet build "%ROOT%\engine\CmGuard\CmGuard.csproj" -c Release --nologo
)
echo [CmGuard] Starting supervised CompMaster Daemon on desktop...
echo [CmGuard] Emergency Stop Triggers (One-Way Latch):
echo   1. Hotkeys: Win+Alt+K  OR  Ctrl+Alt+Pause
echo   2. Hardware Panic: Move mouse to top-left (0,0) for 350ms  OR  3x Esc within 600ms
echo   3. Heartbeat Hang Guard: automatic kill if CmEngine stalls ^> 5s
echo [CmGuard] To resume after emergency stop: cm resume --reset-kill
"%GUARD%" --engine "%ENGINE%" --state-dir "%ROOT%\.cm_state"
