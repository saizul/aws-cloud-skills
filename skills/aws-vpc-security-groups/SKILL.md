---
name: aws-vpc-security-groups
description: Audit AWS security groups and VPC network exposure from saved aws ec2 describe-security-groups output. An offline script flags SSH, RDP and WinRM open to 0.0.0.0/0 or ::/0, databases and caches (MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Docker API) open to the internet, all-traffic rules, wide port ranges, large public CIDRs, rules without descriptions, a default security group with rules, unused groups (with describe-network-interfaces) and VPCs without flow logs. The skill then designs tiered groups (load balancer, app, database) that reference each other, replaces SSH with SSM Session Manager and gives the exact revoke and authorize commands. Use when the user asks whether ports are open to the world, gets a Security Hub or GuardDuty finding about open SSH or a port scan, reviews a VPC before launch, or wants to clean up security groups.
license: MIT
compatibility: Python 3.8+ standard library only. Works on saved CLI output; never calls AWS or needs credentials.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# VPC and security group review

Find what is reachable from the internet, close what should not be, and move to security
groups that reference each other instead of CIDR ranges. Changing rules can cut off live
traffic, so every change is shown first and applied by the user.

Paths below are relative to this skill's folder (in Claude Code: `${CLAUDE_SKILL_DIR}`).

## When to use

- "Is anything open to the internet?", "lock down our security groups"
- Security Hub EC2.2/EC2.13/EC2.18/EC2.19, GuardDuty port-probe or SSH brute-force findings
- Pre-launch network review; database reachable from the internet; SSH key sharing for access

## When not to use

- Security groups inside CloudFormation/CDK templates: `aws-iac-template-review`
- WAF rules, Shield, CloudFront geo-blocking: AWS WAF documentation
- Kubernetes NetworkPolicies inside EKS: cluster-level tooling

## Workflow

1. **Collect** (the user runs these per region):
   ```bash
   aws ec2 describe-security-groups > sgs.json
   aws ec2 describe-network-interfaces > enis.json      # optional: unused groups
   aws ec2 describe-vpcs > vpcs.json                     # optional: flow logs
   aws ec2 describe-flow-logs > flow-logs.json
   ```
2. **Audit**:
   ```bash
   python3 scripts/sg_audit.py sgs.json --enis enis.json --vpcs vpcs.json --flow-logs flow-logs.json
   python3 scripts/sg_audit.py sgs.json --json --min-severity info --fail-on high
   ```
3. **Find out what uses each risky group** before changing it: from `enis.json` (instance,
   load balancer, RDS, Lambda ENIs) and by asking. A world-open port on a load balancer
   group is normal for 80/443; on an instance or database it is not.
4. **Design the target** with [references/patterns.md](references/patterns.md):
   - ALB group: 443 (and 80 for redirect) from `0.0.0.0/0` and `::/0`, or from the
     CloudFront managed prefix list.
   - App group: app port only from the ALB group id.
   - DB group: DB port only from the app group id.
   - Admin access: SSM Session Manager or EC2 Instance Connect Endpoint, no port 22.
5. **Write the change set** as CLI commands or IaC diff: `authorize-security-group-ingress`
   for the new rules first, then `revoke-security-group-ingress` for the old ones, so
   traffic is never cut. Include the rollback (the revoked rule as an authorize command).
6. **Verify**: re-collect and re-run the audit; test the app path end to end; check
   from outside that the port is closed (for example `nc -vz HOST 22` from a machine outside
   the VPC times out). Recommend AWS Config rules `restricted-ssh` and
   `vpc-default-security-group-closed` to keep it that way.

## Output

```
18 security groups: 3 critical, 1 high, 4 low

CRITICAL sg.world_admin_port     sg-0a1 (bastion)  tcp/22 open to 0.0.0.0/0
CRITICAL sg.world_database_port  sg-0b2 (db)       tcp/5432 open to 0.0.0.0/0
CRITICAL sg.world_all_traffic    sg-0c3 (temp-debug) all traffic open to 0.0.0.0/0
HIGH     sg.world_port_range     sg-0d4 (app)      tcp/8000-9000 open to 0.0.0.0/0
LOW      vpc.no_flow_logs        vpc-0e5

Change set (apply in order, after confirming): add db 5432 from sg-0d4 -> revoke
5432 from 0.0.0.0/0; app 8080 from ALB sg -> revoke 8000-9000; delete temp-debug
(unused); replace bastion with Session Manager. Rollback commands included.
```
