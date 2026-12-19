@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================
echo   NetGuard Monitor - Hapus Auto-Start
echo ============================================
echo.

schtasks /delete /f /tn "NetGuardMonitor" >nul 2>&1
if %errorlevel%==0 (
  echo [OK] Auto-start NetGuard Monitor telah dicopot.
) else (
  echo [INFO] Task "NetGuardMonitor" tidak ditemukan - mungkin belum pernah dipasang.
)
echo.
pause
