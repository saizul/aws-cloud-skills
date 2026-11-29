# Disaster recovery plan - SYSTEM / COMPANY

Owner: NAME. Last reviewed: DATE. Next restore test: DATE.

## 1. Systems and targets

| System | Data store | RPO | RTO | Retention | Strategy | Backup source |
| --- | --- | --- | --- | --- | --- | --- |
| Orders API | RDS PostgreSQL `orders-prod` | 15 min | 2 h | 35 d + 12 monthly | backup and restore + PITR | AWS Backup `prod-standard`, copy to eu-central-1 |
|  |  |  |  |  |  |  |

## 2. Roles and contacts

- Incident lead (decides to restore or fail over):
- Technical lead per system:
- Communication to customers:
- AWS account / break-glass access holders:

## 3. Scenarios

| Scenario | Detection | Action | Expected recovery time |
| --- | --- | --- | --- |
| Bad deploy or deleted data | alarm / user report | point-in-time restore to a new instance, switch config | |
| Availability Zone outage | health checks | Multi-AZ failover (automatic) | minutes |
| Region outage | AWS Health, alarms | restore copies in DR region from IaC | |
| Account compromise / ransomware | GuardDuty, unexpected deletes | restore from backup account vault | |

## 4. Restore runbook (per data store)

1. Declare the incident and freeze deployments.
2. Pick the recovery point (time before the problem): `aws backup list-recovery-points-by-backup-vault --backup-vault-name VAULT`.
3. Restore to a **new** resource: `aws backup start-restore-job ...` or `aws rds restore-db-instance-to-point-in-time ...`.
4. Validate data: row counts, latest records, application smoke test.
5. Switch traffic: update the secret / parameter / DNS record the application uses.
6. Keep the old resource until the incident review is done; then delete it.
7. Record actual RPO and RTO below.

## 5. Restore test log

| Date | System | Recovery point age | Measured RTO | Problems found | Fixed by |
| --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |
