---
name: aws-cloudwatch-alarms
description: Set up and audit CloudWatch alarms that page someone for real problems. Generates a reviewed CloudFormation template with a baseline alarm set (Lambda errors, throttles and p95 duration against the timeout, ALB and API Gateway 5xx and latency, RDS CPU, storage and memory, SQS message age and dead-letter queues, EC2 status checks, DynamoDB throttles) wired to an SNS topic, and audits saved describe-alarms output for alarms with no actions, disabled actions, INSUFFICIENT_DATA, wrong TreatMissingData, noisy single datapoints and resources with no alarm at all. Use when the user asks what to monitor on AWS, wants alerts for a Lambda, API, database or queue, finds out about outages from customers, has alarms stuck in INSUFFICIENT_DATA, or wants to clean up noisy CloudWatch alarms.
license: MIT
compatibility: Python 3.8+ standard library only. Works on local JSON; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# CloudWatch alarms

Alarm on symptoms users feel (errors, latency, backlog, capacity running out), route every
alarm to a person, and keep the set small enough that nobody mutes it.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "What should we alarm on?", "set up alerts for our Lambda/API/RDS/SQS"
- Outages noticed by customers first; alarms stuck in INSUFFICIENT_DATA; alert fatigue
- Reviewing `aws cloudwatch describe-alarms` output before an audit or launch

## When not to use

- Log search, dashboards and tracing design: use CloudWatch Logs Insights / X-Ray docs
- Third-party monitoring (Datadog, Grafana): the thresholds in
  [references/recommended-alarms.md](references/recommended-alarms.md) still apply
- Cost of CloudWatch itself: `aws-cost-reduction`

## Workflow

1. **Inventory what runs.** Ask for the critical resources, or have the user save
   `aws lambda list-functions`, `aws elbv2 describe-load-balancers`,
   `aws rds describe-db-instances` and `aws sqs list-queues`. Write a small inventory JSON
   ([references/inventory.md](references/inventory.md); example in
   [assets/inventory.example.json](assets/inventory.example.json)). Include Lambda
   timeouts so duration alarms are relative to them.
2. **Audit existing alarms** (if any):
   ```bash
   aws cloudwatch describe-alarms > alarms.json        # the user runs this
   python3 scripts/cw_alarms.py audit alarms.json --inventory inventory.json
   python3 scripts/cw_alarms.py audit alarms.json --json --fail-on medium
   ```
   Fix `cw.no_actions` first: an alarm nobody receives is worse than none (it gives false
   confidence).
3. **Generate the baseline** for resources without alarms:
   ```bash
   python3 scripts/cw_alarms.py generate inventory.json --prefix prod- > alarms.yaml
   python3 scripts/cw_alarms.py generate inventory.json --format json > alarms.json
   ```
   Review every threshold with the user: the defaults in
   [references/recommended-alarms.md](references/recommended-alarms.md) are a starting
   point, not truth. Low-traffic services need count thresholds, high-traffic services
   need rates (metric math, shown in the reference).
4. **Route notifications.** One SNS topic per severity (page vs ticket). Subscribe email for
   a start; AWS Chatbot (Slack/Teams) or a pager for production. Confirm the subscription
   e-mail, or nothing arrives.
5. **Deploy through the user's IaC**: the user runs
   `aws cloudformation deploy --template-file alarms.yaml --stack-name prod-alarms --parameter-overrides AlarmTopicArn=arn:aws:sns:...`
   or ports the alarms to CDK/Terraform. Do not create alarms with ad-hoc CLI calls in
   production unless the user wants that.
6. **Test**: `aws cloudwatch set-alarm-state --alarm-name NAME --state-value ALARM --state-reason test`
   on one alarm and confirm the notification arrives; it returns to the real state on the
   next evaluation.
7. **Re-audit** after deployment: no high/medium findings, every inventory resource covered.

## Output

```
Audit: 23 alarms, 5 without actions, 4 INSUFFICIENT_DATA (deleted functions), 3 error
alarms with TreatMissingData=missing; not covered: rds:prod-db, sqs_dlq:orders-dlq

Generated prod-alarms (14 alarms) -> SNS topic ops-page
  lambda orders-api: Errors >= 1 (5 min), Throttles >= 1, p95 Duration >= 8000 ms (timeout 10 s)
  rds prod-db: CPU >= 80% 15 min, FreeStorageSpace <= 10 GiB, FreeableMemory <= 256 MiB
  sqs orders-dlq: any visible message
Next: confirm SNS subscription, deploy, test with set-alarm-state, delete 4 stale alarms.
```
