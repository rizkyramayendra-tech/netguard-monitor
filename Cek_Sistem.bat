@echo off
REM ============================================================
REM  NetGuard Monitor v15.0 - Cek Sistem & Perbaikan Mandiri
REM  Diagnostik satu-klik: Python, dependensi, Npcap, port 8080.
REM ============================================================
title NetGuard Monitor - Cek Sistem
cd /d "%~dp0"
color 0B

echo.
echo   ================================================
echo    NetGuard Monitor v15.0 - Diagnostik Sistem
echo   ================================================
echo.

set "OK=0" & set "WARN=0" & set "FAIL=0"

REM ---------- 1. Python ----------
echo [1/5] Memeriksa Python...
python --version >nul 2>&1
if errorlevel 1 (
  echo   [GAGAL] Python tidak ditemukan. Instal Python 3.10+ dari python.org
  set /a FAIL+=1
) else (
  for /f "tokens=2" %%v in ('python --version 2^>^&1') do set "PYVER=%%v"
  echo   [OK] Python %PYVER%
  set /a OK+=1
)

REM ---------- 2. Dependensi ----------
echo.
echo [2/5] Memeriksa dependensi Python...
python -c "import fastapi, uvicorn, sqlalchemy, requests, scapy" >nul 2>&1
if errorlevel 1 (
  echo   [PERBAIKAN] Dependensi belum lengkap - mencoba instalasi...
  pip install -r requirements.txt
  python -c "import fastapi, uvicorn, sqlalchemy, requests, scapy" >nul 2>&1
  if errorlevel 1 (
    echo   [GAGAL] Instalasi dependensi gagal. Coba manual: pip install -r requirements.txt
    set /a FAIL+=1
  ) else (
    echo   [OK] Dependensi berhasil dipasang
    set /a OK+=1
  )
) else (
  echo   [OK] Semua dependensi utama tersedia
  set /a OK+=1
)

REM ---------- 3. Npcap / Driver paket ----------
echo.
echo [3/5] Memeriksa driver Npcap (Windows)...
sc query npcap >nul 2>&1
if errorlevel 1 (
  echo   [PERINGATAN] Layanan Npcap tidak ditemukan.
  echo   ARP scan & IDS butuh Npcap + hak Administrator.
  echo   Unduh: https://npcap.com lalu jalankan NetGuard sebagai Administrator.
  set /a WARN+=1
) else (
  echo   [OK] Npcap terpasang
  set /a OK+=1
)

REM ---------- 4. Hak Administrator ----------
echo.
echo [4/5] Memeriksa hak Administrator...
net session >nul 2>&1
if errorlevel 1 (
  echo   [PERINGATAN] Tidak berjalan sebagai Administrator.
  echo   Jalankan ulang Cek_Sistem.bat / NetGuard sebagai Administrator
  echo   untuk ARP scan & pemblokiran optimal.
  set /a WARN+=1
) else (
  echo   [OK] Hak Administrator aktif
  set /a OK+=1
)

REM ---------- 5. Port 8080 / Server ----------
echo.
echo [5/5] Memeriksa port 8080 dan server...
curl -s -o nul -m 3 http://localhost:8080/api/status
if errorlevel 1 (
  echo   [INFO] Server belum berjalan - mencoba menyalakan...
  start "" /min cmd /c "python run.py"
  timeout /t 8 /nobreak >nul
  curl -s -o nul -m 3 http://localhost:8080/api/status
  if errorlevel 1 (
    echo   [GAGAL] Server gagal start di port 8080.
    echo   Cek port dipakai aplikasi lain atau log error run.py.
    set /a FAIL+=1
  ) else (
    echo   [OK] Server NetGuard aktif di http://localhost:8080
    set /a OK+=1
  )
) else (
  echo   [OK] Server NetGuard aktif di http://localhost:8080
  set /a OK+=1
)

REM ---------- Ringkasan ----------
echo.
echo   ================================================
echo    Hasil: %OK% OK  -  %WARN% peringatan  -  %FAIL% gagal
echo   ================================================
if %FAIL% GTR 0 (
  echo.
  echo   Ada pemeriksaan yang gagal. Perbaiki item [GAGAL] di atas,
  echo   lalu jalankan ulang Cek_Sistem.bat.
) else if %WARN% GTR 0 (
  echo.
  echo   Sistem berfungsi dengan peringatan - lihat catatan di atas.
) else (
  echo.
  echo   Semua pemeriksaan lolos. NetGuard Monitor siap digunakan.
)
echo.
pause
