@echo off
rem Removes the whole lab from AWS: forensic snapshots, the n8n user's access keys, then the stack
rem (instance, Lambda, queue, table, GuardDuty detector). The budget stack is left in place on purpose.
cd /d "%~dp0"
set REGION=eu-west-2
aws sts get-caller-identity --query Arn --output text || (echo AWS CLI is not signed in. & pause & exit /b 1)
choice /m "Delete the SOAR lab from region %REGION%"
if errorlevel 2 exit /b
for /f %%s in ('aws ec2 describe-snapshots --region %REGION% --owner-ids self --filters Name^=tag:soar-lab^,Values^=true --query "Snapshots[].SnapshotId" --output text') do (
  echo Deleting snapshot %%s
  aws ec2 delete-snapshot --region %REGION% --snapshot-id %%s
)
for /f %%k in ('aws iam list-access-keys --user-name soar-lab-n8n --query "AccessKeyMetadata[].AccessKeyId" --output text') do (
  echo Deleting access key %%k
  aws iam delete-access-key --user-name soar-lab-n8n --access-key-id %%k
)
aws cloudformation delete-stack --region %REGION% --stack-name soar-lab
echo Waiting for the stack to finish deleting...
aws cloudformation wait stack-delete-complete --region %REGION% --stack-name soar-lab && echo Lab removed.
echo.
echo Check nothing is left (all three should be empty):
aws guardduty list-detectors --region %REGION% --query DetectorIds --output text
aws ec2 describe-instances --region %REGION% --filters Name=tag:soar-lab,Values=true Name=instance-state-name,Values=running,stopped --query "Reservations[].Instances[].InstanceId" --output text
aws ec2 describe-snapshots --region %REGION% --owner-ids self --filters Name=tag:soar-lab,Values=true --query "Snapshots[].SnapshotId" --output text
pause
