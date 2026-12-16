@echo off
rem Starts the SOAR lab's own n8n in Docker (http://localhost:5679). Docker Desktop must be running.
cd /d "%~dp0"
if not exist .env (
  echo Creating .env with a fresh random webhook secret...
  powershell -NoProfile -Command "$s = -join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }); (Get-Content .env.example) -replace '^SOAR_WEBHOOK_SECRET=$', ('SOAR_WEBHOOK_SECRET=' + $s) | Set-Content -Encoding ascii .env"
)
docker compose up -d || (echo. & echo Docker failed. Is Docker Desktop running? & pause & exit /b 1)
echo Waiting for n8n to start...
timeout /t 15 /nobreak >nul
echo SOAR lab n8n is running at http://localhost:5679
echo First time only: run import-workflows.cmd
pause
