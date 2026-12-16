@echo off
rem Reloads .env (use after changing any setting or adding a key).
cd /d "%~dp0"
docker compose up -d --force-recreate || (pause & exit /b 1)
timeout /t 15 /nobreak >nul
echo Restarted with the current .env
pause
