---
name: aws-iac-template-review
description: Review AWS CloudFormation templates, SAM templates and AWS CDK apps (via cdk synth output in cdk.out) before deploy. An offline script checks S3 buckets without Block Public Access or versioning, public bucket policies, RDS without encryption, backups or deletion protection, publicly accessible databases, DynamoDB without point-in-time recovery, stateful resources without DeletionPolicy Retain, security groups open to the internet, IAM wildcards and AdministratorAccess, IAM users and access keys, literal passwords and secrets, secret parameters without NoEcho, deprecated Lambda runtimes, log groups without retention, unencrypted EBS and EFS, IMDSv1 launch templates and HTTP listeners. The skill maps each finding to the CDK property or CloudFormation fix and reviews change sets for replacements. Use when the user shares a CloudFormation or SAM template, a CDK stack, asks for an infrastructure-as-code security review, or wants a CI gate for templates.
license: MIT
compatibility: Python 3.8+ standard library for JSON templates; YAML templates need PyYAML (optional) or conversion with cdk synth --json or cfn-flip. Never calls AWS.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# CloudFormation and CDK template review

Catch the expensive mistakes (public data, lost databases, leaked secrets) before
`deploy`, and review the change set so an update never replaces a database by surprise.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Review this CloudFormation/SAM template", "is our CDK stack secure?"
- Before the first deploy of a stack, or before merging a pull request that changes it
- Adding a template check to CI; reviewing a change set that shows `Replacement: True`

## When not to use

- Terraform: use a Terraform-specific skill or tfsec/Checkov
- Live resources already deployed: `aws-s3-bucket-security`, `aws-vpc-security-groups`,
  `aws-lambda-review`, `aws-iam-policy-review`
- Full rule coverage for compliance frameworks: run cfn-lint, cfn-guard or Checkov as
  well; this script focuses on the high-impact checks

## Workflow

1. **Get the synthesized template**:
   - CDK: `npx cdk synth` (writes `cdk.out/<Stack>.template.json`), then review `cdk.out/`.
   - SAM: `sam build` then `.aws-sam/build/template.yaml`, or the source `template.yaml`.
   - CloudFormation: the template file. YAML needs PyYAML (`pip install pyyaml`) or
     `cfn-flip template.yaml > template.json`.
2. **Run the review**:
   ```bash
   python3 scripts/cfn_review.py cdk.out/
   python3 scripts/cfn_review.py template.yaml --json --fail-on high
   ```
   CDK findings show the construct path (`aws:cdk:path`), so you can find the line in the
   CDK code.
3. **Explain and fix** each critical/high finding with the CDK property or CloudFormation
   property from [references/fixes.md](references/fixes.md). Prefer secure defaults in
   shared constructs over one-off fixes.
4. **Secrets**: for `cfn.literal_secret` and `cfn.param_secret_default`, the value is in git
   history; tell the user to rotate it, then use `ManageMasterUserPassword`,
   `secretsmanager.Secret` generation or `{{resolve:secretsmanager:...}}`. Do not print it.
5. **Check updates, not only the template**: for an existing stack, the user creates a
   change set and shares it:
   ```bash
   aws cloudformation create-change-set --stack-name S --change-set-name review \
     --template-body file://template.json --capabilities CAPABILITY_NAMED_IAM
   aws cloudformation describe-change-set --stack-name S --change-set-name review > cs.json
   ```
   Or `npx cdk diff`. Flag every `"Replacement": "True"` on a stateful resource (database,
   bucket, table, file system): renaming a logical id or changing an immutable property
   replaces it.
6. **Suggest guard rails**: stack termination protection, a stack policy that denies
   `Update:Replace` on databases, `cdk-nag` (AwsSolutions pack) in the CDK app, and this
   script or cfn-lint in CI with `--fail-on high`.

## Output

```
cdk.out/OrdersStack.template.json: 2 critical, 3 high, 4 medium

CRITICAL cfn.literal_secret    Db (OrdersStack/Db/Resource) MasterUserPassword literal
CRITICAL cfn.sg_world_sensitive DbSg tcp/5432 open to the internet
HIGH     cfn.s3_public_access_block Uploads (OrdersStack/Uploads/Resource)
MEDIUM   cfn.no_retain          OrdersTable DeletionPolicy Delete (default)

CDK fixes: rds.DatabaseInstance credentials Credentials.fromGeneratedSecret('admin');
db.connections.allowDefaultPortFrom(appSg); s3.Bucket blockPublicAccess BLOCK_ALL,
enforceSSL true, versioned true; dynamodb.Table removalPolicy RETAIN, pointInTimeRecovery.
Rotate the leaked DB password. Change set: no replacements.
