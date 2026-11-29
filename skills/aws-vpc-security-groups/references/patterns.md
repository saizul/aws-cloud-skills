# Security group patterns

## Three tiers that reference each other

```bash
VPC=vpc-0123456789abcdef0
ALB=$(aws ec2 create-security-group --group-name web-alb --description "ALB" --vpc-id $VPC --query GroupId --output text)
APP=$(aws ec2 create-security-group --group-name web-app --description "App" --vpc-id $VPC --query GroupId --output text)
DB=$(aws ec2 create-security-group --group-name web-db --description "DB" --vpc-id $VPC --query GroupId --output text)

aws ec2 authorize-security-group-ingress --group-id $ALB --ip-permissions \
  'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0,Description="HTTPS"}],Ipv6Ranges=[{CidrIpv6=::/0,Description="HTTPS"}]'
aws ec2 authorize-security-group-ingress --group-id $APP --ip-permissions \
  "IpProtocol=tcp,FromPort=8080,ToPort=8080,UserIdGroupPairs=[{GroupId=$ALB,Description=from-alb}]"
aws ec2 authorize-security-group-ingress --group-id $DB --ip-permissions \
  "IpProtocol=tcp,FromPort=5432,ToPort=5432,UserIdGroupPairs=[{GroupId=$APP,Description=from-app}]"
```

Group references follow instances as they scale; CIDR rules do not.

## Only CloudFront may reach the ALB

Use the AWS managed prefix list `com.amazonaws.global.cloudfront.origin-facing`:

```bash
PL=$(aws ec2 describe-managed-prefix-lists \
  --filters Name=prefix-list-name,Values=com.amazonaws.global.cloudfront.origin-facing \
  --query 'PrefixLists[0].PrefixListId' --output text)
aws ec2 authorize-security-group-ingress --group-id $ALB --ip-permissions \
  "IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{PrefixListId=$PL}]"
```

Add a secret custom header check at the ALB too, since any CloudFront distribution matches.

## Replace SSH with Session Manager

1. Instance role gets the managed policy `AmazonSSMManagedInstanceCore`.
2. SSM agent is preinstalled on Amazon Linux, Ubuntu and Windows AMIs from AWS.
3. Private subnets without NAT need interface endpoints `ssm`, `ssmmessages`, `ec2messages`.
4. `aws ssm start-session --target i-0123456789abcdef0`; port forwarding for databases:
   `aws ssm start-session --target i-... --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters host=db.internal,portNumber=5432,localPortNumber=5432`
5. Revoke port 22. Sessions are logged (CloudTrail, optional S3/CloudWatch session logs).

EC2 Instance Connect Endpoint is the alternative when you need real SSH without a public IP.

## Safe change order

```bash
# 1. add the new, narrower rule
aws ec2 authorize-security-group-ingress --group-id sg-db --ip-permissions \
  'IpProtocol=tcp,FromPort=5432,ToPort=5432,UserIdGroupPairs=[{GroupId=sg-app}]'
# 2. confirm the app still connects, then remove the wide rule
aws ec2 revoke-security-group-ingress --group-id sg-db --ip-permissions \
  'IpProtocol=tcp,FromPort=5432,ToPort=5432,IpRanges=[{CidrIp=0.0.0.0/0}]'
# rollback = the same JSON with authorize-security-group-ingress
```

Security group changes apply immediately; existing tracked connections may continue until
they close.

## Default security group

Every VPC has one; new resources land in it when nobody picks a group. CIS recommends no
rules at all:

```bash
aws ec2 revoke-security-group-ingress --group-id sg-default --ip-permissions "$(aws ec2 describe-security-groups --group-ids sg-default --query 'SecurityGroups[0].IpPermissions')"
aws ec2 revoke-security-group-egress  --group-id sg-default --ip-permissions "$(aws ec2 describe-security-groups --group-ids sg-default --query 'SecurityGroups[0].IpPermissionsEgress')"
```

Check first that nothing uses it (`describe-network-interfaces --filters Name=group-id,Values=sg-default`).

## Network ACLs and flow logs

- NACLs are stateless and per subnet; keep them default-allow unless you have a specific
  reason, and do the filtering in security groups.
- Flow logs: start with `--traffic-type REJECT` to S3 for cheap visibility, or ALL to
  CloudWatch Logs for investigations:
  `aws ec2 create-flow-logs --resource-type VPC --resource-ids vpc-... --traffic-type REJECT --log-destination-type s3 --log-destination arn:aws:s3:::flow-logs-bucket`

## Egress

Outbound "all traffic to 0.0.0.0/0" is the default and not reported by the script. For
sensitive workloads restrict egress to the VPC endpoints, the database and required
external hosts (via a proxy or AWS Network Firewall for domain filtering).
