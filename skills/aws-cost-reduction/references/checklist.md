# Cost reduction checklist

Read-only commands to find waste. Run per region (`--region`), or loop over
`aws ec2 describe-regions --query 'Regions[].RegionName' --output text`.

## Quick wins (low risk)

| Waste | Find it | Fix |
| --- | --- | --- |
| Unattached EBS volumes | `aws ec2 describe-volumes --filters Name=status,Values=available --query 'Volumes[].[VolumeId,Size,VolumeType,CreateTime]' --output table` | Snapshot if unsure, then delete |
| gp2 volumes | `aws ec2 describe-volumes --filters Name=volume-type,Values=gp2 --query 'Volumes[].[VolumeId,Size]'` | `aws ec2 modify-volume --volume-id ID --volume-type gp3` (online, about 20% cheaper) |
| Old snapshots | `aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[?StartTime<=\`2026-01-01\`].[SnapshotId,VolumeSize,StartTime]'` | Delete or move to EBS Snapshots Archive; use AWS Backup lifecycle |
| Unused Elastic IPs / public IPv4 | `aws ec2 describe-addresses --query 'Addresses[?AssociationId==null].[PublicIp,AllocationId]'` | Release; every public IPv4 costs about 3.65 USD/month |
| Log groups without retention | `aws logs describe-log-groups --query 'logGroups[?retentionInDays==null].[logGroupName,storedBytes]'` | `aws logs put-retention-policy --log-group-name NAME --retention-in-days 30` |
| Idle load balancers | `aws elbv2 describe-load-balancers` + CloudWatch `RequestCount` (ALB) or `ActiveFlowCount` (NLB) near 0 for 14 days | Delete after confirming no DNS points at it |
| Incomplete multipart uploads | S3 Storage Lens, or lifecycle rule `AbortIncompleteMultipartUpload` | Add the lifecycle rule to every bucket |
| Forgotten stacks and test environments | `aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE` | Tag with owner and expiry; delete unowned ones after asking |

## Network (often the surprise)

- **NAT Gateway** bills per hour and per GB processed. Add **gateway endpoints** for S3 and
  DynamoDB (free), interface endpoints for ECR/STS/Secrets Manager when traffic is high,
  and check what downloads through NAT (container image pulls, OS updates, backups to S3).
  Usage types: `NatGateway-Hours`, `NatGateway-Bytes`.
- **Cross-AZ traffic** (`DataTransfer-Regional-Bytes`) costs on both sides: keep chatty
  services and their databases in the same AZ where availability allows.
- **Internet egress** (`DataTransfer-Out-Bytes`): CloudFront is cheaper per GB than direct
  egress from EC2/S3 and caches.

## Compute

- Rightsize with **AWS Compute Optimizer** (free; needs 14 days of metrics).
- **Graviton** (`m7g`, `c7g`, `t4g`, `r7g`) is typically 20% cheaper at equal or better
  performance; Lambda `arm64` likewise.
- Stop non-production at night and weekends (AWS Instance Scheduler, or an EventBridge
  schedule): about 65% saving on those instances.
- **Spot** for stateless, interruptible work (CI runners, batch, dev ECS/EKS nodes).
- **Savings Plans** last: Compute Savings Plans cover EC2, Fargate and Lambda. Commit only
  to the lowest steady hourly spend seen after rightsizing (Cost Explorer > Savings Plans >
  Recommendations).

## Databases

- Dev/test RDS: stop when unused (auto-starts after 7 days), smaller classes, single-AZ.
- gp3 storage for RDS; delete manual snapshots no longer needed.
- Aurora: I/O-Optimized when I/O is more than about 25% of Aurora cost.
- DynamoDB: on-demand for spiky or low traffic, provisioned with auto scaling for steady
  traffic; Standard-IA table class for rarely read tables; TTL for expiring items.

## Storage

- S3 Intelligent-Tiering for unknown access patterns (no retrieval fees), lifecycle to
  Glacier Instant/Flexible Retrieval for archives, expire noncurrent versions.
- S3 request costs: many small `PUT`/`LIST` calls from jobs; batch them.

## Observability

- CloudWatch Logs ingestion is usually the cost, not storage: lower log levels in
  production, drop health-check logs, use the Infrequent Access log class for audit logs.
- Custom metrics: each unique metric name plus dimension set is billed; avoid high-cardinality
  dimensions (user id, request id).

## Guard rails after the clean-up

```bash
aws budgets create-budget --account-id ACCOUNT --budget file://budget.json \
  --notifications-with-subscribers file://notify.json
aws ce create-anomaly-monitor --anomaly-monitor '{"MonitorName":"services","MonitorType":"DIMENSIONAL","MonitorDimension":"SERVICE"}'
```

Activate cost allocation tags (`owner`, `env`, `project`) in Billing so next month's export
can be grouped by team.
