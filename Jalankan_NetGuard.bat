@echo off
REM ============================================================
REM  NetGuard Monitor - Launcher 1-klik (Windows)
REM  Jalankan file ini untuk memulai server + dashboard.
REM ============================================================
title NetGuard Monitor
cd /d "%~dp0"

REM --- Cari Python: prioritaskan instalasi lokal yang diketahui ---
set "PY_EXE=C:\Users\laptop\AppData\Local\Programs\Python\Python312\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

echo ============================================
echo   NetGuard Monitor v15.0
echo   Dashboard: http://localhost:8080
echo ============================================
echo.

"%PY_EXE%" run.py
if errorlevel 1 (
    echo.
    echo [!] Gagal menjalankan run.py. Pastikan dependensi terinstal:
    echo     "%PY_EXE%" -m pip install -r requirements.txt
)
pause
