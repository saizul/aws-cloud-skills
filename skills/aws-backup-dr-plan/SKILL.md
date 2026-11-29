---
name: aws-backup-dr-plan
description: Plan backups and disaster recovery on AWS for a small team - agree RPO and RTO per system, pick a DR strategy (backup and restore, pilot light, warm standby, multi-site), design AWS Backup plans with cross-region and cross-account copies, Vault Lock and cold storage lifecycle, and write a restore runbook with a test schedule. An offline script checks saved get-backup-plan JSON against the RPO (by simulating the cron schedules), retention, copy and vault-lock requirements and catches cold-storage lifecycles AWS rejects. Use when the user asks how to back up RDS, DynamoDB, EBS, EFS or S3 on AWS, needs a DR plan or business continuity document, prepares for an audit asking about RPO and RTO, worries about ransomware or accidental deletion, or reviews an existing AWS Backup plan.
license: MIT
compatibility: Python 3.8+ standard library only. Works on saved CLI output; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# AWS backup and DR plan

A backup counts only when someone has restored it. Agree targets with the business, build
the plan that meets them, check it with the script, and schedule restore tests.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "How should we back up our AWS stuff?", "we need a DR plan", "what is our RPO?"
- Reviewing an AWS Backup plan; audit questions on backup retention and restore tests
- Ransomware or "an engineer deleted the prod database" scenarios

## When not to use

- Pure S3 data protection settings (versioning, Object Lock) on one bucket: `aws-s3-bucket-security`
- Monitoring that backups ran: add alarms with `aws-cloudwatch-alarms` (AWS Backup
  publishes `NumberOfBackupJobsFailed` in the `AWS/Backup` namespace)
- Multi-region active-active application design in depth: AWS Well-Architected Reliability Pillar

## Workflow

1. **List systems and agree targets.** For each system ask: what data, where it lives
   (RDS, Aurora, DynamoDB, EBS, EFS, S3), how much data loss is acceptable (RPO), how long
   it may be down (RTO), and how long backups must be kept (legal/contract). Write them in
   the table of [assets/dr-plan-template.md](assets/dr-plan-template.md).
2. **Pick a strategy per system** with [references/strategies.md](references/strategies.md):
   backup and restore (RTO hours, cheapest), pilot light (tens of minutes), warm standby
   (minutes), multi-site active-active (near zero, most expensive). Most small teams need
   backup and restore with cross-region copies plus point-in-time recovery for databases.
3. **Design the AWS Backup plan**: rules for daily/weekly/monthly retention, continuous
   backup for RDS/Aurora/S3 when RPO is under a few hours, copy to another region and
   ideally to a separate backup account, a dedicated vault with Vault Lock, tag-based
   selection (`backup=daily`). Example JSON in
   [references/backup-plan-examples.md](references/backup-plan-examples.md).
4. **Check the plan** (saved output or the JSON you are about to create):
   ```bash
   aws backup get-backup-plan --backup-plan-id ID > plan.json        # the user runs this
   aws backup list-backup-vaults > vaults.json
   python3 scripts/backup_plan_check.py plan.json --rpo-hours 24 --retention-days 35 --require-copy \
     --vaults vaults.json --region eu-west-1
   python3 scripts/backup_plan_check.py plan.json --json
   ```
   Fix every high finding (RPO missed, retention short, no copy, cold-storage lifecycle under 90 days).
5. **Write the restore runbook** in the template: who decides to fail over, exact restore
   steps per resource type (restore creates a new resource: new endpoint, new name), DNS or
   config switch, data validation, and how to fail back.
6. **Schedule restore tests**: AWS Backup restore testing (automated, monthly) plus a
   game day at least yearly where the team restores into a clean account or region and
   measures the real RTO. Record results in the template.
7. **Do not create or delete backup plans, vaults or recovery points yourself.** Give the
   commands or IaC; Vault Lock in compliance mode cannot be undone after the grace period,
   so say so before the user enables it.

## Output

```
Systems: orders DB (RDS Postgres) RPO 15 min / RTO 2 h; uploads (S3) RPO 24 h / RTO 8 h

Strategy: backup and restore + PITR; copies to eu-central-1 in backup account 222233334444
Plan check (prod-daily): HIGH backup.no_copy, HIGH backup.cold_too_short (cold 30 d, delete 60 d),
MEDIUM backup.vault_unlocked; worst-case RPO 32 h vs target 24 h (start window 8 h)
Fixes: CopyActions to arn:aws:backup:eu-central-1:222233334444:backup-vault:dr,
DeleteAfterDays 120, StartWindowMinutes 60, continuous backup for RDS, Vault Lock governance.
Runbook: assets/dr-plan-template.md filled; first restore test booked for next Tuesday.
```
