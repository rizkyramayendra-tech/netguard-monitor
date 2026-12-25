@echo off
REM ============================================================
REM  NetGuard Monitor - Build .exe Standalone (PyInstaller)
REM  Hasil: dist\NetGuardMonitor.exe  (onefile, tanpa konsol, admin)
REM ============================================================
setlocal
cd /d "%~dp0"

echo [*] Memeriksa PyInstaller...
python -c "import PyInstaller" 2>nul
if errorlevel 1 (
    echo [!] PyInstaller belum terinstal. Menginstal...
    python -m pip install pyinstaller
    if errorlevel 1 (
        echo [GAGAL] Tidak dapat menginstal PyInstaller.
        pause
        exit /b 1
    )
)

echo [*] Membersihkan artefak build lama...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist NetGuardMonitor.spec del /q NetGuardMonitor.spec

echo [*] Memulai build NetGuardMonitor.exe (onefile --noconsole --uac-admin)...
python -m PyInstaller ^
    --name NetGuardMonitor ^
    --onefile ^
    --noconsole ^
    --uac-admin ^
    --icon "frontend\app-icon.ico" ^
    --add-data "frontend;frontend" ^
    --collect-submodules backend ^
    --collect-submodules agent ^
    --hidden-import fastapi ^
    --hidden-import uvicorn ^
    --hidden-import uvicorn.logging ^
    --hidden-import uvicorn.loops ^
    --hidden-import uvicorn.loops.auto ^
    --hidden-import uvicorn.protocols ^
    --hidden-import uvicorn.protocols.http ^
    --hidden-import uvicorn.protocols.http.auto ^
    --hidden-import uvicorn.protocols.websockets ^
    --hidden-import uvicorn.protocols.websockets.auto ^
    --hidden-import uvicorn.lifespan ^
    --hidden-import uvicorn.lifespan.on ^
    --hidden-import sqlalchemy ^
    --hidden-import scapy ^
    --hidden-import scapy.all ^
    --hidden-import requests ^
    --hidden-import dotenv ^
    --hidden-import pystray ^
    --hidden-import PIL ^
    --hidden-import mac_vendor_lookup ^
    --hidden-import runpy ^
    run.py

if errorlevel 1 (
    echo.
    echo [GAGAL] Build gagal. Periksa pesan error di atas.
    pause
    exit /b 1
)

echo.
echo [OK] Build selesai: dist\NetGuardMonitor.exe
echo      Salin file .exe tersebut ke folder mana pun dan jalankan
    echo      sebagai Administrator. Database & pengaturan dibuat
echo      otomatis di samping .exe.
pause
