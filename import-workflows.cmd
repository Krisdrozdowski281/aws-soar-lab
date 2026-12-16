@echo off
rem Imports the 4 workflows and publishes them. Re-running OVERWRITES edits made in the n8n editor
rem (including credentials picked on nodes), and leaves the Stage B SQS intake unpublished.
cd /d "%~dp0"
echo This imports the SOAR workflows into the lab n8n and overwrites any edits made there.
choice /m "Continue"
if errorlevel 2 exit /b
docker exec soar-n8n n8n import:workflow --separate --input=/workflows || (echo Is the lab running? Run start-soar.cmd first. & pause & exit /b 1)
docker exec soar-n8n n8n publish:workflow --id=DrozzGateway0001
docker exec soar-n8n n8n publish:workflow --id=SoarErrors000009
docker exec soar-n8n n8n publish:workflow --id=SoarMain00000001
docker compose restart n8n
timeout /t 15 /nobreak >nul
echo Done. Open http://localhost:5679 or run run-tests.cmd
pause
