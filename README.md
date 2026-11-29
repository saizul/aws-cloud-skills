# aws-cloud-skills

[![CI](https://github.com/saizul/aws-cloud-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/aws-cloud-skills/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/aws-cloud-skills?sort=semver)](https://github.com/saizul/aws-cloud-skills/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/aws-cloud-skills?style=social)](https://github.com/saizul/aws-cloud-skills/stargazers)

**Practical AWS Agent Skills for Claude Code and Codex - least-privilege IAM, public S3 buckets, the monthly bill, alarms, Lambda, security groups, CloudFormation/CDK and backups - with tested scripts that read your saved CLI output instead of guessing.**

Eight skills for the AWS reviews every developer and small team ends up doing. Each one
gives the agent a step-by-step workflow, the decision points and the exact commands, and
ships a standard-library-only Python script that works **offline** on JSON or CSV you
exported yourself.

- **No credentials, no API calls.** The scripts never call AWS and never ask for access
  keys. You run read-only `aws ... describe/get` commands (or export a CSV), the agent
  analyses the files.
- **Safe by default.** Every change (policy, security group rule, backup plan) is shown as
  a command or IaC diff for you to run, with a rollback. Secret values found in Lambda
  environment variables or templates are never printed, only their names.
- **Deterministic.** Findings have stable check ids, severities, `--json` output and
  CI-friendly exit codes (`--fail-on high`).
- **Tested.** 180+ tests with realistic fixtures (authorization details, bucket policies,
  Cost Explorer CSVs, describe-alarms, list-functions, describe-security-groups, CDK synth
  output, AWS Backup plans) on Python 3.11-3.13 in CI.

## Skills

| Skill | What it does | Try asking |
| --- | --- | --- |
| [aws-iam-policy-review](skills/aws-iam-policy-review/SKILL.md) | Lints identity, trust and resource policies (or `get-account-authorization-details`): `Action "*"`, service wildcards, `NotAction` allows, privilege escalation (`iam:PassRole`, `CreatePolicyVersion` ...), secrets/KMS on `*`, public principals, GitHub OIDC trust without `sub`, broad AWS managed policies; rewrites them least-privilege | "Is our ci-deploy role too powerful? Here is auth.json" |
| [aws-s3-bucket-security](skills/aws-s3-bucket-security/SKILL.md) | Audits a bucket from saved `s3api` output: public policy/ACL, Block Public Access, TLS-only deny, cross-account grants, Object Ownership, encryption + Bucket Keys, versioning, logging, lifecycle; CloudFront OAC fix plan | "Security Hub says media-prod is public - fix it without breaking the site" |
| [aws-cost-reduction](skills/aws-cost-reduction/SKILL.md) | Reads a Cost Explorer CSV (console export, long tables or CUR columns): top drivers, month-over-month jumps, new charges, mapped to concrete savings (NAT, gp3, Graviton, Savings Plans, log retention, public IPv4...) | "Our bill went up 30% in October, here is the Cost Explorer CSV" |
| [aws-cloudwatch-alarms](skills/aws-cloudwatch-alarms/SKILL.md) | Generates a reviewed CloudFormation alarm baseline (Lambda, ALB, API Gateway, RDS, SQS + DLQ, EC2, DynamoDB) and audits `describe-alarms`: no actions, INSUFFICIENT_DATA, TreatMissingData, noisy alarms, uncovered resources | "What should we alarm on for our orders API?" |
| [aws-lambda-review](skills/aws-lambda-review/SKILL.md) | Reviews `list-functions` + resource policies: deprecated runtimes, secrets in env vars (names only), failed states, timeouts/memory, arm64, DLQ, single-subnet VPC, public function URLs, confused deputy; plus a handler code checklist | "We got the Python 3.9 deprecation e-mail - review our Lambdas" |
| [aws-vpc-security-groups](skills/aws-vpc-security-groups/SKILL.md) | Audits `describe-security-groups`: SSH/RDP and databases open to the world, all-traffic rules, wide ranges, default group rules, unused groups, VPCs without flow logs; tiered group design and safe change order | "Is anything in our VPC open to the internet?" |
| [aws-iac-template-review](skills/aws-iac-template-review/SKILL.md) | Reviews CloudFormation, SAM and `cdk synth` output: public buckets, unencrypted/public RDS, no backups or PITR, missing `DeletionPolicy`, world-open SGs, IAM wildcards, literal secrets, `NoEcho`, IMDSv1, HTTP listeners; CDK fixes with construct paths | "Review cdk.out before we deploy the new stack" |
| [aws-backup-dr-plan](skills/aws-backup-dr-plan/SKILL.md) | RPO/RTO per system, DR strategy choice, AWS Backup plan design (copies, Vault Lock, cold storage), restore runbook template; checker simulates cron schedules against your RPO and retention | "We need a DR plan for our RDS and S3 data - RPO 1 hour" |

## Install

### Claude Code: plugin marketplace (recommended)

```text
/plugin marketplace add saizul/aws-cloud-skills
/plugin install aws-cloud-skills@aws-cloud-skills
```

Or from your shell:

```bash
claude plugin marketplace add saizul/aws-cloud-skills
claude plugin install aws-cloud-skills@aws-cloud-skills
```

Plugin skills are namespaced, e.g. `/aws-cloud-skills:aws-iam-policy-review`. Claude also
picks them up automatically when your request matches a skill's description. Update later
with `/plugin marketplace update aws-cloud-skills`.

### Claude Code: copy the skills

```bash
git clone https://github.com/saizul/aws-cloud-skills.git
# all projects (personal skills)
mkdir -p ~/.claude/skills && cp -r aws-cloud-skills/skills/* ~/.claude/skills/
# or just one project
mkdir -p .claude/skills && cp -r aws-cloud-skills/skills/aws-cost-reduction .claude/skills/
```

Each release also has one zip per skill and an all-skills zip under
[Releases](https://github.com/saizul/aws-cloud-skills/releases).

### Codex CLI

Codex reads skills from `~/.agents/skills` (all repositories) and `.agents/skills` in a
repository (from the current directory up to the repository root):

```bash
git clone https://github.com/saizul/aws-cloud-skills.git
mkdir -p ~/.agents/skills && cp -r aws-cloud-skills/skills/* ~/.agents/skills/
# or per repository
mkdir -p .agents/skills && cp -r aws-cloud-skills/skills/aws-iac-template-review .agents/skills/
```

Codex also ships a `$skill-installer` skill that can install skills from a GitHub
repository; ask it to install from `saizul/aws-cloud-skills`. Skill locations and the
installer are described in the [Codex skills documentation](https://developers.openai.com/codex/skills);
check it if your Codex version behaves differently. [AGENTS.md](AGENTS.md) explains how
Codex and other agents should use these skills.

### Any other agent

The skills follow the open [Agent Skills format](https://agentskills.io/specification):
a folder with `SKILL.md` (YAML frontmatter + instructions), `scripts/`, `references/` and
`assets/`. Point your agent at the folder, or run the scripts yourself; every script has `--help`.

## Usage examples

```text
> Here is auth.json from get-account-authorization-details. Anything scary?
  (iam_policy_lint.py: ci-deploy trusts GitHub OIDC with no sub condition, so any
   repository can assume it; app-runtime has AdministratorAccess. Proposes a trust
   condition for repo:acme/web:environment:production and a scoped policy, with the
   create-policy-version command and the rollback version.)

> Our AWS bill jumped in October. costs.csv attached.
  (cost_report.py: EC2-Other +73%, CloudWatch +51%; the usage-type export shows
   NatGateway-Bytes. Suggests an S3 gateway endpoint and log retention first, with
   the read-only commands to confirm and the expected monthly saving.)

> Review cdk.out before I deploy.
  (cfn_review.py: the RDS password is a literal in the template, the uploads bucket
   has no Block Public Access, the orders table would be deleted with the stack. Gives
   the CDK property for each fix and tells you to rotate the leaked password.)
```

Run the scripts directly too:

```bash
python3 skills/aws-iam-policy-review/scripts/iam_policy_lint.py auth.json --fail-on high
python3 skills/aws-s3-bucket-security/scripts/s3_bucket_audit.py s3-my-bucket --account-id 111122223333
python3 skills/aws-cost-reduction/scripts/cost_report.py costs.csv --fail-on-increase 20
python3 skills/aws-cloudwatch-alarms/scripts/cw_alarms.py generate inventory.json > alarms.yaml
python3 skills/aws-cloudwatch-alarms/scripts/cw_alarms.py audit alarms.json --inventory inventory.json
python3 skills/aws-lambda-review/scripts/lambda_audit.py functions.json --policy fn.policy.json
python3 skills/aws-vpc-security-groups/scripts/sg_audit.py sgs.json --enis enis.json
python3 skills/aws-iac-template-review/scripts/cfn_review.py cdk.out/ --json
python3 skills/aws-backup-dr-plan/scripts/backup_plan_check.py plan.json --rpo-hours 24 --require-copy
```

## How skills work

At startup the agent loads only each skill's `name` and `description` (about 100 tokens
each). When your request matches a description, it reads that skill's `SKILL.md`: the
workflow, decision points and safety rules. Longer material lives in `references/` and is
read only when a step needs it; `assets/` holds files to copy (an alarm inventory example,
a DR plan template). Scripts run as normal commands, so their output is exact and repeatable.

```
skills/<skill-name>/
  SKILL.md          frontmatter (name, description) + workflow
  scripts/          standalone Python 3 helpers (stdlib only, --help, --json)
  references/       checks, patterns, snippets
  assets/           templates and examples to copy
```

## FAQ

**Do the scripts need AWS credentials or call AWS?**
No. They read files: CLI output you saved with your own read-only credentials, or a CSV you
exported from the console. Nothing is sent anywhere; no telemetry.

**Which permissions do I need to collect the inputs?**
Read-only ones. The AWS managed policies `ReadOnlyAccess` or `SecurityAudit` cover the
`describe`/`get` commands; Cost Explorer exports need billing view access.

**Will the agent change my account?**
Not on its own. The skills tell the agent to show the exact command or IaC change and wait
for you. Destructive or irreversible steps (deleting resources, Vault Lock compliance mode)
come with an explicit warning.

**Does it replace Security Hub, Trusted Advisor, cfn-lint or Checkov?**
No. Those cover far more rules. These skills explain findings in context, prioritise them
for a small team and produce the fix; the scripts are a fast, dependency-free first pass
that also works in CI.

**My Lambda environment variables contain secrets. Is it safe to run the review?**
The script prints variable names only. Keep the `list-functions` output local and rotate
anything the review finds.

**Is this affiliated with AWS?**
No. AWS and the service names are trademarks of Amazon.com, Inc. or its affiliates; this
project is independent.

## Roadmap

Ideas for new skills (great first contributions; see [CONTRIBUTING.md](CONTRIBUTING.md)):

- `aws-account-baseline` - CloudTrail, GuardDuty, root MFA, password policy, budgets, IAM Access Analyzer for a new account
- `aws-rds-review` - parameter groups, engine versions, storage autoscaling, Performance Insights, RDS Proxy
- `aws-ecs-fargate-review` - task definitions: secrets, read-only root FS, logging, CPU/memory sizing
- `aws-eks-cluster-review` - endpoint access, IRSA / Pod Identity, add-on versions, node group upgrades
- `aws-cloudfront-review` - TLS policy, OAC, cache policies, security headers, WAF
- `aws-terraform-review` - the same checks for `terraform show -json` plans
- `aws-tagging-strategy` - tag policy, cost allocation tags, compliance report from resource exports
- `aws-incident-response` - first hour after a leaked access key: contain, investigate with CloudTrail, recover

## Contributing

Contributions are welcome: new checks, new skills, fixtures from real (redacted) exports,
fixes and better docs. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the skill template, the
quality bar and how to run the validator and tests:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python tools/validate_skills.py && ruff check . && ruff format --check . && pytest
```

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md) and report security issues
privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) (c) Saizul Amin
