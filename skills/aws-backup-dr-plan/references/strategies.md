# DR strategies

| Strategy | Typical RPO | Typical RTO | What runs in the DR region | Cost |
| --- | --- | --- | --- | --- |
| Backup and restore | hours (minutes with PITR) | hours to a day | nothing; backups are copied there | lowest |
| Pilot light | minutes | tens of minutes to hours | data replicated (Aurora Global Database, DynamoDB global tables, S3 replication); compute off or scaled to zero | low |
| Warm standby | seconds to minutes | minutes | scaled-down full stack serving no or little traffic | medium |
| Multi-site active/active | near zero | near zero | full stack serving traffic | highest |

Choose per system, not per company. Ask what one hour of downtime and one hour of lost
data costs, and compare with the monthly cost of the strategy.

## Per service

| Service | Backup | Point in time | Cross-region |
| --- | --- | --- | --- |
| RDS / Aurora | automated backups (1-35 days), snapshots, AWS Backup | yes, to the second within retention | snapshot copy, AWS Backup copy, cross-region read replica, Aurora Global Database |
| DynamoDB | on-demand backups, AWS Backup | PITR, 35 days | AWS Backup copy, global tables |
| EBS | snapshots, AWS Backup | no (snapshot times only) | snapshot copy |
| EFS | AWS Backup | no | AWS Backup copy, EFS replication |
| S3 | versioning, AWS Backup for S3 (continuous up to 35 days) | yes with AWS Backup continuous | Cross-Region Replication, AWS Backup copy |
| EC2 instances | AMIs / AWS Backup | no | AMI copy |

## Threats and the control that covers them

- **Accidental delete or bad deploy**: PITR, versioning, deletion protection, DeletionPolicy Retain.
- **Region outage**: copies and replicas in a second region, infrastructure as code to rebuild.
- **Compromised account / ransomware**: copies in a **separate backup account** in the same
  AWS Organization, AWS Backup Vault Lock, no human admin access to that account day to day.
- **Silent corruption**: retention long enough to go back before it started (monthly copies).
- **Lost keys**: customer managed KMS keys in the backup account; cross-account copies need
  the destination key policy to allow the source account.

## Things that surprise people

- A restore creates a **new** resource (new RDS endpoint, new table name). Plan the DNS or
  configuration switch.
- Cold storage (EBS, EFS, DynamoDB, some others) needs at least 90 days in cold before deletion.
- RDS automated backups are deleted with the instance unless retained; take a final snapshot.
- Copying encrypted snapshots across accounts needs a customer managed key (not the default `aws/rds` key).
- Restore time grows with data size; measure it, do not guess.
