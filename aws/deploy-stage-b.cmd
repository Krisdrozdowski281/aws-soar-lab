@echo off
rem STAGE B ONLY. Creates real AWS resources in YOUR account (small cost, see docs\COST.md).
rem Run from an AWS CLI profile that is an admin IAM user or SSO role. Never the root user.
cd /d "%~dp0"
set REGION=eu-west-2
echo This deploys the SOAR lab to AWS region %REGION% using your current AWS CLI profile:
aws sts get-caller-identity --query Arn --output text || (echo AWS CLI is not signed in. See docs\STAGE-B-RUNBOOK.md & pause & exit /b 1)
set /p EMAIL=Email address for the budget alerts: 
choice /m "Deploy the budget alarm, then the lab"
if errorlevel 2 exit /b
aws cloudformation deploy --region us-east-1 --stack-name soar-lab-budget --template-file 00-budget.yaml --parameter-overrides AlertEmail=%EMAIL% || (pause & exit /b 1)
aws cloudformation deploy --region %REGION% --stack-name soar-lab --template-file soar-lab.yaml --capabilities CAPABILITY_NAMED_IAM || (pause & exit /b 1)
echo.
echo Deployed. Copy these into ..\.env (see docs\STAGE-B-RUNBOOK.md step 4):
aws cloudformation describe-stacks --region %REGION% --stack-name soar-lab --query "Stacks[0].Outputs[].[OutputKey,OutputValue]" --output table
pause
