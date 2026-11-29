# Fixes: CloudFormation property and CDK equivalent

| Check | CloudFormation | CDK (TypeScript, aws-cdk-lib v2) |
| --- | --- | --- |
| `cfn.s3_public_access_block` | `PublicAccessBlockConfiguration` with all four flags `true` | `blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL` (default in recent CDK) |
| `cfn.s3_public_acl` | remove `AccessControl: PublicRead` | remove `publicReadAccess: true`; use CloudFront + OAC (`origins.S3BucketOrigin.withOriginAccessControl`) |
| `cfn.s3_versioning` | `VersioningConfiguration: {Status: Enabled}` | `versioned: true` |
| `cfn.s3_encryption` | `BucketEncryption` with SSE-S3 or SSE-KMS + `BucketKeyEnabled` | `encryption: s3.BucketEncryption.S3_MANAGED` or `KMS` with `bucketKeyEnabled: true` |
| `cfn.s3_no_tls` | Deny statement with `aws:SecureTransport` false | `enforceSSL: true` |
| `cfn.s3_public_policy` | add conditions or name principals | `bucket.grantRead(role)` instead of `AnyPrincipal` |
| `cfn.no_retain` | `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain` | `removalPolicy: RemovalPolicy.RETAIN` |
| `cfn.rds_unencrypted` | `StorageEncrypted: true` (set at creation; existing DBs need snapshot copy + restore) | `storageEncrypted: true` |
| `cfn.rds_public` | `PubliclyAccessible: false` | `publiclyAccessible: false`, private subnets |
| `cfn.rds_no_backups` / `cfn.rds_short_backups` | `BackupRetentionPeriod: 7` (up to 35) | `backupRetention: Duration.days(7)` |
| `cfn.rds_deletion_protection` | `DeletionProtection: true` | `deletionProtection: true` |
| `cfn.rds_single_az` | `MultiAZ: true` | `multiAz: true` |
| `cfn.literal_secret` (RDS) | `ManageMasterUserPassword: true` or `{{resolve:secretsmanager:NAME:SecretString:password}}` | `credentials: rds.Credentials.fromGeneratedSecret('admin')` |
| `cfn.ddb_no_pitr` | `PointInTimeRecoverySpecification: {PointInTimeRecoveryEnabled: true}` | `pointInTimeRecoverySpecification: {pointInTimeRecoveryEnabled: true}` |
| `cfn.ddb_deletion_protection` | `DeletionProtectionEnabled: true` | `deletionProtection: true` |
| `cfn.sg_world_sensitive` / `cfn.sg_world_port` | `SourceSecurityGroupId` instead of `CidrIp: 0.0.0.0/0` | `db.connections.allowFrom(app, ec2.Port.tcp(5432))` |
| `cfn.iam_admin`, `cfn.iam_service_wildcard`, `cfn.iam_resource_wildcard` | explicit actions and ARNs | `table.grantReadData(fn)`, `bucket.grantPut(fn)`, `queue.grantSendMessages(fn)` |
| `cfn.iam_admin_managed` | remove `arn:aws:iam::aws:policy/AdministratorAccess` | remove `ManagedPolicy.fromAwsManagedPolicyName('AdministratorAccess')` |
| `cfn.iam_user`, `cfn.iam_access_key` | roles assumed by services or IAM Identity Center users | `new iam.Role(...)` with a service principal; GitHub OIDC role for CI |
| `cfn.param_no_echo` / `cfn.param_secret_default` | `NoEcho: true`, no `Default`; better a dynamic reference | `secretsmanager.Secret.fromSecretNameV2(...)`, `SecretValue.secretsManager(...)` |
| `cfn.lambda_deprecated_runtime` | newer `Runtime` | `runtime: lambda.Runtime.NODEJS_22_X` / `PYTHON_3_13` |
| `cfn.log_retention` | `RetentionInDays: 30` | `logRetention` / `logGroup: new logs.LogGroup(..., {retention: RetentionDays.ONE_MONTH})` |
| `cfn.ebs_unencrypted` / `cfn.ebs_gp2` | `Encrypted: true`, `VolumeType: gp3` | `encrypted: true`, `volumeType: ec2.EbsDeviceVolumeType.GP3`; or account-level EBS encryption by default |
| `cfn.efs_unencrypted` | `Encrypted: true` | `encrypted: true` (default in CDK v2) |
| `cfn.imdsv1` | `MetadataOptions: {HttpTokens: required}` | `requireImdsv2: true` |
| `cfn.kms_rotation` | `EnableKeyRotation: true` | `enableKeyRotation: true` |
| `cfn.alb_http` | HTTP listener `DefaultActions` redirect to HTTPS 443 | `alb.addRedirect()` |
| `cfn.cloudfront_http` | `ViewerProtocolPolicy: redirect-to-https` | `viewerProtocolPolicy: ViewerProtocolPolicy.REDIRECT_TO_HTTPS` |
| `cfn.sqs_no_dlq` | `RedrivePolicy: {deadLetterTargetArn: ..., maxReceiveCount: 5}` | `deadLetterQueue: {queue: dlq, maxReceiveCount: 5}` |

## Default DeletionPolicy

CloudFormation deletes most resources when the stack is deleted or the resource is
replaced. Exceptions: `AWS::RDS::DBCluster` and `AWS::RDS::DBInstance` (outside a cluster)
default to `Snapshot`. The script therefore only asks for `Retain` on S3 buckets, DynamoDB
tables, EFS, KMS keys, ElastiCache replication groups, Cognito user pools and OpenSearch
domains.

## Replacement triggers to watch in change sets

- Changing a logical id (renaming a construct id in CDK, moving a construct)
- Setting a physical name (`BucketName`, `TableName`, `DBInstanceIdentifier`) on an existing resource
- Immutable properties: RDS `StorageEncrypted`, `KmsKeyId`, DynamoDB `KeySchema`, EFS `Encrypted`
- CDK: `cdk diff` marks these with `[-]`/`[+]` pairs and "requires replacement"

## Complementary tools

- `cfn-lint` (schema and best-practice rules), `cfn-guard` (policy as code), `cdk-nag`
  (rules inside the CDK app), Checkov. This script is a fast, dependency-free first pass.
