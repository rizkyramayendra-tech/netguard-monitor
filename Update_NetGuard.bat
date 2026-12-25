@echo off
REM ============================================================
REM  NetGuard Monitor - Update satu klik
REM  git pull origin main, lalu rebuild .exe bila dist\ ada
REM ============================================================
setlocal
cd /d "%~dp0"

echo [*] Mengambil pembaruan terbaru dari GitHub (origin main)...
git pull origin main
if errorlevel 1 (
    echo.
    echo [PERINGATAN] git pull gagal. Pastikan tidak ada konflik
    echo            dan koneksi internet aktif. Build dibatalkan.
    pause
    exit /b 1
)

echo.
echo [*] Memeriksa apakah NetGuardMonitor.exe perlu dibangun ulang...
if exist "dist\NetGuardMonitor.exe" (
    echo [*] dist\NetGuardMonitor.exe ditemukan - rebuild otomatis...
    call Build_EXE.bat
) else (
    echo [*] Tidak ada dist\NetGuardMonitor.exe - mode Python,
    echo    tidak perlu rebuild .exe.
    echo    Jalankan ulang: python run.py  (atau netguard_tray.py)
)

echo.
echo [OK] Proses update selesai.
pause
