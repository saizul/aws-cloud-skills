---
name: aws-s3-bucket-security
description: Audit an S3 bucket's security from saved aws s3api output - bucket policy (public principals, missing aws SecureTransport deny, cross-account grants), Block Public Access at bucket and account level, ACL grants to AllUsers or AuthenticatedUsers, Object Ownership, default encryption and Bucket Keys, versioning, access logging and lifecycle rules. An offline script reports findings and the skill writes a fixed bucket policy, a CloudFront Origin Access Control setup for public sites, and the exact CLI fixes. Use when the user asks whether a bucket is public, got an "S3 bucket publicly accessible" alert from Security Hub or Trusted Advisor, shares a bucket policy, hosts a static site on S3, or wants to lock down buckets holding backups, logs or customer files.
license: MIT
compatibility: Python 3.8+ standard library only. Works on saved CLI output; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# S3 bucket security review

Decide whether a bucket is (or could become) public, fix it without breaking the apps that
use it, and add the baseline protections: TLS only, ACLs off, versioning, sensible lifecycle.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Is this bucket public?", Security Hub S3.1/S3.2/S3.8, Trusted Advisor or Access Analyzer alerts
- Reviewing or writing a bucket policy; cross-account access to a bucket
- Static website on S3, presigned URLs, buckets for backups, logs or customer uploads

## When not to use

- IAM identity policies that grant S3 access: `aws-iam-policy-review`
- Buckets defined in CloudFormation/CDK: `aws-iac-template-review` (then come back here for the live bucket)
- S3 cost (storage classes, request costs): `aws-cost-reduction`

## Workflow

1. **Collect read-only output** (the user runs this; a missing configuration returns an
   error, which is fine: the file stays empty and that setting is reported as not checked):
   ```bash
   B=my-bucket; mkdir -p s3-$B && cd s3-$B
   aws s3api get-bucket-policy --bucket $B > policy.json
   aws s3api get-public-access-block --bucket $B > public-access-block.json
   aws s3api get-bucket-acl --bucket $B > acl.json
   aws s3api get-bucket-ownership-controls --bucket $B > ownership.json
   aws s3api get-bucket-encryption --bucket $B > encryption.json
   aws s3api get-bucket-versioning --bucket $B > versioning.json
   aws s3api get-bucket-logging --bucket $B > logging.json
   aws s3api get-bucket-lifecycle-configuration --bucket $B > lifecycle.json
   aws s3control get-public-access-block --account-id ACCOUNT > account-pab.json
   ```
   Note: `get-bucket-versioning` and `get-bucket-logging` print nothing when never enabled;
   an empty file is read as "off". Empty files for other commands mean "not configured".
2. **Run the audit**:
   ```bash
   python3 scripts/s3_bucket_audit.py s3-my-bucket --bucket my-bucket --account-id 111122223333
   python3 scripts/s3_bucket_audit.py s3-my-bucket --json --fail-on high
   ```
3. **Decide if the bucket must be public.** Almost never: for websites and downloads use
   CloudFront with Origin Access Control (OAC) and keep Block Public Access on. Truly public
   data (open datasets) should be read-only, in a dedicated bucket, documented.
4. **Check who uses the bucket before tightening.** Ask which apps, roles, accounts and
   services (CloudFront, ALB logs, CloudTrail, replication) write or read it. Removing a
   statement can break log delivery or a partner integration.
5. **Write the fixes** from [references/policies.md](references/policies.md):
   TLS-only deny, OAC policy for CloudFront, cross-account read with `aws:PrincipalOrgID`,
   VPC-endpoint-only access, lifecycle rules. Merge them into the existing policy; keep
   existing service statements.
6. **Give the commands, do not run them**: `put-public-access-block`,
   `put-bucket-ownership-controls` (BucketOwnerEnforced), `put-bucket-policy`,
   `put-bucket-versioning`, `put-bucket-lifecycle-configuration`. Order: policy changes and
   OAC first, then Block Public Access, then ACLs off, so a website is never down.
7. **Verify**: re-collect and re-run the audit; check IAM Access Analyzer "public access"
   findings are resolved; fetch an object anonymously (`curl -I https://BUCKET.s3.amazonaws.com/key`
   should be 403).

## Output

```
Bucket media-prod
CRITICAL s3.public_acl       ACL grants READ to everyone (AllUsers)
HIGH     s3.bucket_pab_off   BlockPublicPolicy, RestrictPublicBuckets not enabled
MEDIUM   s3.no_tls_deny      plain HTTP accepted
MEDIUM   s3.versioning_off

Plan (website served from this bucket, so: CloudFront first)
1. Create OAC + distribution; add the OAC statement (policies.md)  2. switch DNS
3. put-public-access-block all true  4. ownership BucketOwnerEnforced (drops the ACL)
5. add DenyInsecureTransport  6. versioning + noncurrent expiry 30 d
Verify: anonymous GET 403, CloudFront 200, Access Analyzer no public finding.
```
