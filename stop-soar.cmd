@echo off
rem Stops the SOAR lab n8n. Workflows, history and the audit log are kept.
cd /d "%~dp0"
docker compose stop
pause
