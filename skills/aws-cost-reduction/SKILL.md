---
name: aws-cost-reduction
description: Cut an AWS bill using a Cost Explorer CSV export (console download grouped by service, usage type, region or account) or Cost and Usage Report columns. An offline script finds the top cost drivers, their share, month-over-month changes and new charges, and maps each driver to concrete savings (EC2 rightsizing and Graviton, Savings Plans, gp2 to gp3, NAT Gateway and data transfer, idle load balancers and public IPv4, CloudWatch log retention, S3 lifecycle, RDS and DynamoDB capacity). The skill then produces a prioritised savings checklist with estimated impact, risk and the commands to find the waste. Use when the user says the AWS bill is too high or jumped, shares a Cost Explorer or billing CSV, asks how to reduce EC2, RDS, NAT or data transfer costs, or wants a FinOps review for a small team.
license: MIT
compatibility: Python 3.8+ standard library only. Works on exported CSV; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# AWS cost reduction

Turn a cost export into a short, ordered list of changes that save real money, starting
with the safe ones. Never delete or stop resources yourself; give the user the evidence and
the command.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Our AWS bill doubled", "why is EC2-Other so high?", "reduce our AWS costs"
- A Cost Explorer CSV, a billing CSV or CUR extract is shared
- Planning Savings Plans or Reserved Instances; a monthly cost review

## When not to use

- Pricing a new architecture from scratch: use the AWS Pricing Calculator
- Security findings in the same account: the security skills in this repository
- Invoices, tax and credits disputes: AWS Billing support

## Workflow

1. **Get the export.** Cost Explorer > Group by **Service**, granularity **Monthly**, last
   3-6 months > Download as CSV. For a deeper look, also export Group by **Usage type**
   (filter to the top service). Ask which environments run in the account and what is
   expected to grow.
2. **Summarise**:
   ```bash
   python3 scripts/cost_report.py costs-by-service.csv
   python3 scripts/cost_report.py costs-by-usage-type.csv --top 15
   python3 scripts/cost_report.py costs.csv --json
   python3 scripts/cost_report.py costs.csv --fail-on-increase 20   # exit 1 if last month grew > 20%
   ```
   It prints totals per period, top drivers with share, biggest changes and where to look.
3. **Explain the jump first** if the user asked "why": the largest positive deltas, new
   groups (pct "new") and usage types behind them. Ask about launches, migrations, traffic
   spikes or forgotten test stacks in that month.
4. **Find the waste** for each top driver with the read-only commands in
   [references/checklist.md](references/checklist.md) (unattached EBS volumes, old
   snapshots, idle load balancers, unused Elastic IPs, gp2 volumes, log groups without
   retention, NAT Gateway bytes). The user runs them and shares the output.
5. **Prioritise** by impact and risk: quick wins with no risk first (delete unattached
   volumes after a snapshot, log retention, gp3, S3 lifecycle), then rightsizing, then
   commitments (Savings Plans only for the steady baseline, after rightsizing).
   Estimate savings from the CSV numbers and state assumptions.
6. **Hand over the plan**: each item with owner, expected monthly saving, risk, command
   or console path, and how to verify in next month's export. Suggest an AWS Budget with
   alerts and Cost Anomaly Detection if they have none.

## Output

```
Last 3 months 14,820 USD; October +31% vs September (+1,190 USD)

Why October grew: EC2-Other +640 (NatGateway-Bytes, new), CloudWatch +310 (log ingestion)

| # | Change | Saving/month | Risk | How |
| 1 | S3 gateway endpoint for the private subnets | ~450 | low | VPC > Endpoints > com.amazonaws.REGION.s3 |
| 2 | 30-day retention on 14 log groups | ~280 | low | aws logs put-retention-policy ... |
| 3 | gp2 -> gp3 on 22 volumes | ~120 | low | aws ec2 modify-volume --volume-type gp3 |
| 4 | Stop dev RDS nights/weekends | ~200 | medium | Instance Scheduler or EventBridge |
| 5 | 1-year Compute Savings Plan for the 2,100/month baseline | ~550 | medium (commitment) | after 1-4 |
Verify: next month's export, same grouping.
```
