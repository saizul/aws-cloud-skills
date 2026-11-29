# Bucket policy and configuration snippets

Merge statements into the existing policy; a bucket has exactly one policy document.

## Deny plain HTTP (DenyInsecureTransport)

```json
{
  "Sid": "DenyInsecureTransport",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
  "Condition": {"Bool": {"aws:SecureTransport": "false"}}
}
```

Optionally also deny old TLS: `"NumericLessThan": {"s3:TlsVersion": "1.2"}`.

## CloudFront Origin Access Control (private bucket behind a CDN)

```json
{
  "Sid": "AllowCloudFrontOAC",
  "Effect": "Allow",
  "Principal": {"Service": "cloudfront.amazonaws.com"},
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::BUCKET/*",
  "Condition": {"StringEquals": {"AWS:SourceArn": "arn:aws:cloudfront::ACCOUNT:distribution/DISTRIBUTION_ID"}}
}
```

Use the bucket's REST endpoint as origin (not the website endpoint), and set a default root
object. Origin Access Identity (OAI) is legacy; prefer OAC.

## Read access for your whole AWS Organization

```json
{
  "Sid": "OrgRead",
  "Effect": "Allow",
  "Principal": "*",
  "Action": ["s3:GetObject", "s3:ListBucket"],
  "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
  "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-xxxxxxxxxx"}}
}
```

## Only through a VPC endpoint

```json
{
  "Sid": "DenyOutsideVpce",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
  "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}
}
```

Careful: this also blocks the console and your admins unless you add an exception
(`aws:PrincipalArn` of a break-glass role). Test with a non-critical bucket first.

## Commands (the user runs them)

```bash
aws s3api put-public-access-block --bucket BUCKET --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-ownership-controls --bucket BUCKET \
  --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
aws s3api put-bucket-versioning --bucket BUCKET --versioning-configuration Status=Enabled
aws s3api put-bucket-policy --bucket BUCKET --policy file://policy.new.json
aws s3api put-bucket-lifecycle-configuration --bucket BUCKET --lifecycle-configuration file://lifecycle.json
aws s3control put-public-access-block --account-id ACCOUNT --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

Back up the current policy first: `aws s3api get-bucket-policy --bucket BUCKET > policy.backup.json`.

## Lifecycle baseline

```json
{
  "Rules": [
    {
      "ID": "baseline",
      "Status": "Enabled",
      "Filter": {},
      "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
      "NoncurrentVersionExpiration": {"NoncurrentDays": 30}
    }
  ]
}
```

## Facts worth knowing

- Since January 2023 every new object is encrypted (SSE-S3) by default; a missing
  encryption configuration is no longer "unencrypted". Use SSE-KMS for key-level control,
  with Bucket Keys on to cut KMS calls.
- Since April 2023 new buckets have Block Public Access on and ACLs disabled by default.
  Older buckets keep their old settings, so audit those first.
- `RestrictPublicBuckets` makes a public policy ineffective for anonymous and cross-account
  principals even if the policy is public; `BlockPublicPolicy` stops new public policies.
- MFA Delete can only be enabled by the root user with the CLI; Object Lock (set at
  creation, or enabled later on versioned buckets) is the stronger option for backups.
- Presigned URLs work with private buckets; they do not need any public setting.
