@echo off
rem Posts every sample finding to the lab and checks each decision. Safe: dry-run mode changes nothing in AWS.
cd /d "%~dp0"
python tests\test_lambda.py
python tests\run_tests.py
echo.
echo Decision records: %~dp0data\last-test-run.json
echo Audit log:        %~dp0data\audit-log.jsonl
pause
