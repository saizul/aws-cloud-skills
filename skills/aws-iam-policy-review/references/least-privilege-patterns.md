# Least-privilege patterns

Replace ACCOUNT, REGION and names. Keep one purpose per statement and a clear `Sid`.

## Lambda execution role (reads one table, writes one queue, logs)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Logs",
      "Effect": "Allow",
      "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:REGION:ACCOUNT:log-group:/aws/lambda/orders-api:*"
    },
    {
      "Sid": "ReadOrders",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:Query"],
      "Resource": [
        "arn:aws:dynamodb:REGION:ACCOUNT:table/orders",
        "arn:aws:dynamodb:REGION:ACCOUNT:table/orders/index/*"
      ]
    },
    {
      "Sid": "SendEvents",
      "Effect": "Allow",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:REGION:ACCOUNT:order-events"
    },
    {
      "Sid": "ReadOwnSecret",
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "arn:aws:secretsmanager:REGION:ACCOUNT:secret:orders/db-*"
    }
  ]
}
```

Secrets Manager ARNs end in a random 6-character suffix, hence `db-*`.

## GitHub Actions OIDC trust (one repository, one branch or environment)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::ACCOUNT:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:environment:production"}
      }
    }
  ]
}
```

Use `repo:OWNER/REPO:ref:refs/heads/main` for a branch. Never `repo:OWNER/*` for a deploy role.

## iam:PassRole, scoped

```json
{
  "Sid": "PassRuntimeRoleToLambdaOnly",
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::ACCOUNT:role/app-runtime",
  "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
}
```

## Third-party (vendor) cross-account role

```json
{
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::VENDOR_ACCOUNT:role/vendor-integration"},
  "Action": "sts:AssumeRole",
  "Condition": {"StringEquals": {"sts:ExternalId": "value-the-vendor-gave-you"}}
}
```

## Deny everything without MFA (for human users)

```json
{
  "Sid": "DenyWithoutMFA",
  "Effect": "Deny",
  "NotAction": ["iam:ChangePassword", "iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:ListMFADevices", "sts:GetSessionToken"],
  "Resource": "*",
  "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
}
```

`NotAction` is fine in a `Deny`; it is only risky in an `Allow`.

## Tag-based access (ABAC) when ARNs are dynamic

```json
{
  "Effect": "Allow",
  "Action": ["ec2:StartInstances", "ec2:StopInstances"],
  "Resource": "arn:aws:ec2:REGION:ACCOUNT:instance/*",
  "Condition": {"StringEquals": {"aws:ResourceTag/team": "${aws:PrincipalTag/team}"}}
}
```

## Finding what is actually used

- IAM Access Analyzer can generate a policy from CloudTrail activity (console: role >
  "Generate policy"). Review it; it lists actions seen, not actions needed later.
- `aws iam generate-service-last-accessed-details --arn ROLE_ARN` then
  `aws iam get-service-last-accessed-details --job-id ID` shows services never used.
- `aws accessanalyzer validate-policy` catches syntax errors and some security warnings.
