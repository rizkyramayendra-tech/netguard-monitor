@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================
echo   NetGuard Monitor - Pasang Auto-Start
echo ============================================
echo.

if not exist "%~dp0netguard_autostart.vbs" (
  echo [GAGAL] File netguard_autostart.vbs tidak ditemukan.
  pause
  exit /b 1
)

schtasks /create /f /tn "NetGuardMonitor" /sc onlogon /tr "wscript.exe \"%~dp0netguard_autostart.vbs\"" /rl highest

if %errorlevel%==0 (
  echo.
  echo [OK] Auto-start berhasil dipasang (RunLevel: HIGHEST / Administrator)!
  echo.
  echo NetGuard Monitor akan berjalan otomatis di background
  echo setiap kali Windows dinyalakan / user login.
  echo Dashboard tetap bisa dibuka di http://localhost:8080
  echo.
  echo Untuk mencopot: jalankan Hapus_AutoStart.bat
) else (
  echo.
  echo [GAGAL] Gagal memasang auto-start. Coba jalankan sebagai Administrator.
)
echo.
pause
