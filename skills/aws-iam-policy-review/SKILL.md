---
name: aws-iam-policy-review
description: Review AWS IAM policies for least privilege - identity policies, role trust policies and resource policies - from saved JSON. An offline linter flags Action "*", service wildcards such as s3 or iam full access, NotAction or NotResource allows, privilege-escalation actions (iam PassRole, CreatePolicyVersion, AttachRolePolicy) on all resources, secrets and KMS access without resource scope, public principals, GitHub Actions OIDC trust without a sub condition and missing MFA conditions. Then it rewrites the policy with scoped ARNs and conditions. Use when the user pastes or exports an IAM policy, asks whether a role is over-privileged, wants least privilege for a Lambda, ECS task or CI role, reviews get-account-authorization-details output, or sets up GitHub Actions OIDC to AWS.
license: MIT
compatibility: Python 3.8+ standard library only. Works on saved JSON; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# AWS IAM policy review

Find what a policy really allows, explain the risk in plain words, and propose a tighter
policy that still lets the workload do its job. Work only on JSON the user saved; never ask
for access keys and never run commands that change IAM.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Is this IAM policy too broad?", "make this least privilege", "review our roles"
- A policy JSON, `aws iam get-account-authorization-details` output or a trust policy is shared
- Setting up a role for Lambda, ECS, EC2, CI/CD (GitHub Actions OIDC, GitLab), or a third party
- Before attaching a policy that contains `*` anywhere

## When not to use

- S3 bucket policies together with Block Public Access, ACLs and encryption: `aws-s3-bucket-security`
- Policies inside CloudFormation/CDK templates: `aws-iac-template-review` (it lints them in place)
- Organisation-wide SCP design or IAM Identity Center permission sets at scale: give general
  guidance only, and point to AWS Organizations documentation

## Workflow

1. **Get the JSON** (the user runs these with their own read-only credentials):
   ```bash
   aws iam get-account-authorization-details > auth.json          # everything, one file
   aws iam get-role --role-name ROLE > role.json                   # trust policy
   aws iam get-role-policy --role-name ROLE --policy-name P > p.json
   aws iam get-policy-version --policy-arn ARN --version-id v3 > v3.json
   ```
   A pasted policy works too: save it to a file. Ask what the principal is for (which
   service calls it, which buckets, tables, queues), because least privilege depends on it.
2. **Run the linter** (read-only, offline):
   ```bash
   python3 scripts/iam_policy_lint.py auth.json
   python3 scripts/iam_policy_lint.py policies/ --json --fail-on high
   ```
   Severity guide: `critical` = admin or public access now; `high` = escalation path or
   service-wide wildcard; `medium` = data access on `*`, write on `*`; `low`/`info` = hygiene.
3. **Explain each high/critical finding** in one sentence of impact ("any repository on
   GitHub can assume this role", "this role can attach AdministratorAccess to itself").
   Check details and false positives in [references/checks.md](references/checks.md).
4. **Decide the scope**:
   - Which actions are actually used? If CloudTrail is on, suggest IAM Access Analyzer
     policy generation, or `aws iam generate-service-last-accessed-details` and
     `get-service-last-accessed-details` to remove unused services.
   - Which resources? Replace `*` with ARNs; use `${aws:PrincipalTag/...}` or
     `aws:ResourceTag` conditions when ARNs are dynamic.
   - Some actions only support `"Resource": "*"` (most `List*`/`Describe*`, `sts:GetCallerIdentity`,
     `cloudwatch:PutMetricData`); keep those in a separate statement.
5. **Write the tightened policy** using the patterns in
   [references/least-privilege-patterns.md](references/least-privilege-patterns.md)
   (Lambda execution role, ECS task role, GitHub OIDC trust, cross-account with ExternalId,
   MFA-required deny, PassRole with `iam:PassedToService`). Keep `Sid`s descriptive.
6. **Verify**: re-run the linter on the new policy (no high/critical left), and tell the user
   to validate with `aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY
   --policy-document file://new.json` and test in a non-production account first.
7. **Do not apply changes yourself.** Give the exact `aws iam create-policy-version ...
   --set-as-default` or IaC diff and let the user run it. Mention the rollback (previous
   default version id).

## Output

```
Role ci-deploy (trust + 2 inline policies): 2 critical, 1 high, 2 medium

CRITICAL iam.oidc_no_sub   any GitHub repository can assume ci-deploy
CRITICAL iam.admin         Action "*" on "*" in inline policy deploy-all
HIGH     iam.privesc       iam:PassRole on "*" (can pass any role to new Lambda functions)

Proposed policy (replaces deploy-all): s3 sync to arn:aws:s3:::web-prod/*, cloudfront
CreateInvalidation on distribution E123..., PassRole only to app-runtime with
iam:PassedToService lambda.amazonaws.com. Trust condition
repo:acme/web:ref:refs/heads/main. Rollback: set version v2 as default.
```
