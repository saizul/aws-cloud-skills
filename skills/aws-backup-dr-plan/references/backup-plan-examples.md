# AWS Backup plan examples

## Daily + monthly, continuous for databases, copy to a DR region

```json
{
  "BackupPlan": {
    "BackupPlanName": "prod-standard",
    "Rules": [
      {
        "RuleName": "daily-35d",
        "TargetBackupVaultName": "prod-vault",
        "ScheduleExpression": "cron(0 3 ? * * *)",
        "StartWindowMinutes": 60,
        "CompletionWindowMinutes": 480,
        "EnableContinuousBackup": true,
        "Lifecycle": {"DeleteAfterDays": 35},
        "CopyActions": [
          {
            "DestinationBackupVaultArn": "arn:aws:backup:eu-central-1:222233334444:backup-vault:dr-vault",
            "Lifecycle": {"DeleteAfterDays": 35}
          }
        ]
      },
      {
        "RuleName": "monthly-1y",
        "TargetBackupVaultName": "prod-vault",
        "ScheduleExpression": "cron(0 5 1 * ? *)",
        "StartWindowMinutes": 60,
        "Lifecycle": {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 365},
        "CopyActions": [
          {
            "DestinationBackupVaultArn": "arn:aws:backup:eu-central-1:222233334444:backup-vault:dr-vault",
            "Lifecycle": {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 365}
          }
        ]
      }
    ]
  }
}
```

Continuous backup supports RDS, Aurora, S3 and SAP HANA on EC2 and is kept at most 35 days.

## Tag-based selection

```json
{
  "SelectionName": "tagged-daily",
  "IamRoleArn": "arn:aws:iam::111122223333:role/service-role/AWSBackupDefaultServiceRole",
  "Resources": ["*"],
  "Conditions": {"StringEquals": [{"ConditionKey": "aws:ResourceTag/backup", "ConditionValue": "daily"}]}
}
```

```bash
aws backup create-backup-plan --cli-input-json file://plan.json
aws backup create-backup-selection --backup-plan-id ID --backup-selection file://selection.json
```

## Vault Lock

```bash
# governance-like: no ChangeableForDays -> can be removed by privileged users
aws backup put-backup-vault-lock-configuration --backup-vault-name prod-vault \
  --min-retention-days 7 --max-retention-days 400
# compliance mode: after ChangeableForDays (min 3) nobody, including root, can remove it
aws backup put-backup-vault-lock-configuration --backup-vault-name dr-vault \
  --min-retention-days 7 --max-retention-days 400 --changeable-for-days 3
```

Warn the user before compliance mode: it is permanent after the grace period.

## Cron format

AWS Backup uses six fields: `cron(Minutes Hours Day-of-month Month Day-of-week Year)` in
UTC (or the plan's `ScheduleExpressionTimezone`). One of day-of-month and day-of-week must
be `?`. Day-of-week is 1-7 = SUN-SAT. Examples: daily 03:00 `cron(0 3 ? * * *)`, every 6
hours `cron(0 */6 ? * * *)`, weekly Sunday `cron(0 5 ? * SUN *)`, monthly `cron(0 5 1 * ? *)`.

The worst-case RPO is the longest gap between runs plus the start window (a job may start
up to `StartWindowMinutes` late), which `backup_plan_check.py` reports.

## Monitoring

- EventBridge rule on `aws.backup` "Backup Job State Change" with state FAILED or EXPIRED to SNS.
- CloudWatch metric `NumberOfBackupJobsFailed` (namespace `AWS/Backup`).
- AWS Backup Audit Manager frameworks for retention and copy compliance reports.
