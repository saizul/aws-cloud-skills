# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-29

### Added

- `aws-iam-policy-review`: `iam_policy_lint.py` for policy documents, `get-role`,
  `get-policy-version` and `get-account-authorization-details` output (admin and service
  wildcards, NotAction/NotResource/NotPrincipal allows, privilege-escalation actions,
  sensitive data actions on `*`, public principals, OIDC trust without `sub`, account-root
  trust, MFA `Bool` mistakes, broad AWS managed policies) and least-privilege patterns.
- `aws-s3-bucket-security`: `s3_bucket_audit.py` for saved `s3api` output (public policy
  and ACLs, Block Public Access, TLS deny, cross-account, Object Ownership, encryption,
  versioning, logging, lifecycle) and policy snippets including CloudFront OAC.
- `aws-cost-reduction`: `cost_report.py` for Cost Explorer console CSV, long tables and
  CUR columns (top drivers, period changes, savings hints) and a cost checklist with
  read-only commands.
- `aws-cloudwatch-alarms`: `cw_alarms.py` to generate a CloudFormation alarm baseline from
  an inventory and audit `describe-alarms` output, plus recommended alarms.
- `aws-lambda-review`: `lambda_audit.py` (runtimes, secrets in env vars, states, timeouts,
  memory, architecture, DLQ, VPC, logging, resource policies) and a handler code checklist.
- `aws-vpc-security-groups`: `sg_audit.py` (world-open admin/database/all-traffic rules,
  wide ranges, default group, unused groups, VPC flow logs) and security group patterns.
- `aws-iac-template-review`: `cfn_review.py` for CloudFormation/SAM/CDK synth output with
  CloudFormation and CDK fixes.
- `aws-backup-dr-plan`: `backup_plan_check.py` (cron-simulated RPO, retention, cold storage
  minimum, copies, Vault Lock, selections), DR strategies, plan examples and a DR plan template.
- Claude Code plugin marketplace manifest, `tools/validate_skills.py`, CI and release workflows.

[Unreleased]: https://github.com/saizul/aws-cloud-skills/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/saizul/aws-cloud-skills/releases/tag/v0.1.0
