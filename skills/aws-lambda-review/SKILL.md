---
name: aws-lambda-review
description: Review AWS Lambda functions for security, reliability and cost from saved list-functions or get-function-configuration output and resource policies. An offline script flags deprecated or soon-deprecated runtimes, secrets stored in plain environment variables (names only, values never printed), failed states, 15-minute timeouts, 128 MB memory, x86 instead of arm64, missing dead-letter queues or on-failure destinations, single-subnet VPC functions, debug log levels, public function URLs and invoke permissions without aws SourceArn. The skill then reviews handler code for idempotency, retries, timeouts and cold starts. Use when the user asks to review a Lambda function, sees Lambda timeouts, throttles or high cost, gets a runtime deprecation e-mail from AWS, stores API keys in Lambda environment variables, or prepares serverless code for production.
license: MIT
compatibility: Python 3.8+ standard library only. Works on saved CLI output; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# AWS Lambda review

Check configuration with the script, then read the handler code for the problems no
configuration shows: missing idempotency, unbounded retries, clients created per request.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Review this Lambda", "why does it time out / throttle / cost so much"
- AWS "runtime end of support" e-mails; upgrading Node.js or Python runtimes
- Secrets in environment variables; public function URLs; production-readiness checks

## When not to use

- The execution role's permissions in depth: `aws-iam-policy-review`
- Alarms for the function: `aws-cloudwatch-alarms`
- Functions defined in SAM/CloudFormation/CDK before deploy: `aws-iac-template-review`

## Workflow

1. **Collect configuration** (the user runs these; values of environment variables are in
   the output, so keep the files local and do not paste them into chat):
   ```bash
   aws lambda list-functions > functions.json
   aws lambda get-policy --function-name orders-api > orders-api.policy.json   # resource policy, if any
   ```
2. **Run the review**:
   ```bash
   python3 scripts/lambda_audit.py functions.json --policy orders-api.policy.json
   python3 scripts/lambda_audit.py functions.json --json --min-severity low --fail-on high
   ```
   The script prints environment variable **names** only. Never echo values, even when the
   user shares the file.
3. **Triage**: deprecated runtimes and secrets in env vars first (security), then failed
   states and public invoke permissions, then reliability (DLQ, subnets, timeouts), then
   cost (memory, arm64, logs). Check details in [references/checks.md](references/checks.md).
4. **Read the handler code** if available and check against
   [references/code-review.md](references/code-review.md): SDK clients created outside the
   handler, timeouts on outbound calls shorter than the function timeout, idempotency for
   SQS/EventBridge/S3 triggers (at-least-once delivery), partial batch responses for SQS,
   no secrets in logs, structured logging.
5. **Propose changes** as code diffs and IaC/CLI changes. For runtime upgrades give the
   test plan (run the test suite on the new runtime, deploy to a staging alias, shift
   traffic with an alias weight) and the rollback (previous version on the alias).
6. **Secrets**: when env vars hold secrets, move them to Secrets Manager or SSM Parameter
   Store (SecureString), grant `secretsmanager:GetSecretValue` on that one ARN, cache the
   value at init (AWS Parameters and Secrets Lambda Extension or Powertools), and tell the
   user to **rotate** the old values; they are visible to anyone with
   `lambda:GetFunctionConfiguration`.
7. **Verify** by re-running the script on fresh output: no high findings left.

## Output

```
12 functions: 2 high, 3 medium, 9 low/info

HIGH   lambda.deprecated_runtime  legacy-import  python3.8
HIGH   lambda.secret_in_env       orders-api     STRIPE_API_KEY, DB_PASSWORD (values not shown)
MEDIUM lambda.public_url          webhook-in     function URL with AuthType NONE
MEDIUM lambda.single_subnet       orders-api     one AZ

Code (orders-api/handler.py): boto3 client created per invocation; no timeout on the
requests call to the payment API; SQS handler retries the whole batch on one bad message
-> use ReportBatchItemFailures.
Plan: 1 move secrets to Secrets Manager and rotate  2 python3.13 on a staging alias
3 add a second subnet  4 HMAC check or IAM auth on webhook-in
```
