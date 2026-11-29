# iam_policy_lint.py checks

| Check | Severity | Meaning | Typical fix |
| --- | --- | --- | --- |
| `iam.admin` | critical (high if scoped or conditioned) | `Action: "*"` | Explicit action list; Access Analyzer policy generation |
| `iam.service_wildcard` | high on `Resource "*"`, else medium | `s3:*`, `iam:*`, `dynamodb:*` | List the verbs used |
| `iam.action_wildcard` | low | `s3:Get*`, `ec2:Describe*` | Usually fine for read verbs; avoid for `Put*`, `Delete*`, `*Policy*` |
| `iam.not_action_allow` | high | `Allow` + `NotAction` grants everything else, including new services | Explicit `Action` |
| `iam.not_resource_allow` | medium | `Allow` + `NotResource` | Explicit `Resource` |
| `iam.not_principal_allow` | high | `Allow` + `NotPrincipal` | Explicit `Principal` |
| `iam.privesc` | high | escalation-capable actions on all resources (see list below) | Scope to ARNs; `iam:PassedToService` |
| `iam.sensitive_wildcard_resource` | medium | `secretsmanager:GetSecretValue`, `kms:Decrypt`, `ssm:GetParameter*`, `s3:GetObject` ... on `*` without conditions | Scope to the secret/key/bucket ARNs |
| `iam.resource_wildcard` | medium | other write actions on `*` without conditions | ARNs or `aws:ResourceTag` conditions |
| `iam.broad_managed_policy` | critical (AdministratorAccess), high (PowerUserAccess, IAMFullAccess), medium (service FullAccess) | AWS managed policy attached to a user, group or role in authorization details; service-linked roles are skipped | Customer managed policy scoped to the job |
| `iam.public_principal` | critical | `Principal: "*"` without a narrowing condition | Name accounts/roles or add `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceVpce` |
| `iam.public_principal_conditioned` | info | `Principal: "*"` with narrowing keys | Check the condition values |
| `iam.oidc_no_sub` | critical | OIDC trust (GitHub, GitLab, Terraform Cloud) without a `:sub` condition | Pin `repo:OWNER/REPO:ref:refs/heads/main` or `:environment:prod` |
| `iam.trust_account_root` | low | trust names a whole account (`:root`) without ExternalId/org condition | Trust specific role ARNs; ExternalId for third parties |
| `iam.mfa_bool` | low | `Deny` with `Bool aws:MultiFactorAuthPresent` | `BoolIfExists` so access-key calls are denied too |
| `iam.version` | low | missing or `2008-10-17` | `2012-10-17` |
| `iam.duplicate_sid`, `iam.empty`, `iam.invalid`, `iam.size` | low/info | structure | - |

## Privilege-escalation actions checked

`iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:Attach{User,Group,Role}Policy`,
`iam:Put{User,Group,Role}Policy`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`,
`iam:UpdateLoginProfile`, `iam:UpdateAssumeRolePolicy`, `iam:AddUserToGroup`,
`iam:CreateUser`, `iam:CreateRole`, `iam:PassRole`, `lambda:CreateFunction`,
`lambda:UpdateFunctionCode`, `ec2:RunInstances`, `cloudformation:CreateStack`,
`glue:CreateDevEndpoint`, `ssm:SendCommand`, `sts:AssumeRole`.

Wildcards are expanded, so `iam:*`, `iam:Attach*` and `lambda:*` also match.
`ec2:RunInstances` and `lambda:CreateFunction` are only dangerous together with
`iam:PassRole`; the finding lists all matches so you can judge the combination.

## Known false positives

- **Read-only `List*`/`Describe*` on `*`** are not reported as `resource_wildcard`, but
  `s3:GetObject` on `*` is (it reads data).
- **Service-linked or AWS managed policies** in `get-account-authorization-details` are
  skipped (`arn:aws:iam::aws:policy/...`); review their attachments instead. Attaching
  `AdministratorAccess` or `PowerUserAccess` to a workload role is the real issue.
- **Conditions** are treated as narrowing only for the keys in the script
  (`aws:SourceArn`, `aws:SourceAccount`, `aws:SourceVpce`, `aws:PrincipalOrgID` ...).
  A `StringLike` on `*` narrows nothing; read the values.
- **Permission boundaries and SCPs** can block what a policy allows. The linter reads one
  document at a time; mention boundaries when the user has them.
