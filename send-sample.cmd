@echo off
rem Sends ONE sample finding and shows the incident record. Usage: send-sample.cmd 02   (the sample number, default 02)
cd /d "%~dp0"
set N=%1
if "%N%"=="" set N=02
for /f "tokens=1,* delims==" %%a in ('findstr /b "SOAR_WEBHOOK_SECRET=" .env') do set SECRET=%%b
for %%f in (samples\%N%-*.json) do (
  echo Sending %%f
  curl -s -X POST http://localhost:5679/webhook/soar-guardduty -H "Content-Type: application/json" -H "X-Soar-Secret: %SECRET%" --data-binary "@%%f" | python -m json.tool
)
echo.
echo Sending the same sample again within 15 minutes answers "duplicate". That is the dedupe step working.
pause
