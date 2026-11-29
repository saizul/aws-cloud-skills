#!/usr/bin/env python3
"""Review CloudFormation templates and CDK synth output for security, data-loss and cost risks.

Reads JSON templates with the standard library (CDK writes JSON to cdk.out/*.template.json).
YAML templates with short-form tags (!Ref, !Sub, !GetAtt ...) are read when PyYAML is
installed; otherwise convert first (`cdk synth --json`, or `cfn-flip template.yaml`).

Values of passwords, secrets and tokens are never printed. It never calls AWS.
Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
STATEFUL_DEFAULT_DELETE = {
    "AWS::S3::Bucket",
    "AWS::DynamoDB::Table",
    "AWS::EFS::FileSystem",
    "AWS::Logs::LogGroup",
    "AWS::KMS::Key",
    "AWS::SQS::Queue",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::Cognito::UserPool",
    "AWS::OpenSearchService::Domain",
}
DATA_LOSS_TYPES = STATEFUL_DEFAULT_DELETE - {"AWS::Logs::LogGroup", "AWS::SQS::Queue"}
ADMIN_DB_PORTS = {
    22,
    3389,
    3306,
    5432,
    1433,
    1521,
    27017,
    6379,
    11211,
    9200,
    2375,
    5985,
}
IAM_TYPES = {
    "AWS::IAM::Role",
    "AWS::IAM::Policy",
    "AWS::IAM::ManagedPolicy",
    "AWS::IAM::User",
    "AWS::IAM::Group",
    "AWS::IAM::AccessKey",
}
SECRET_KEY = re.compile(r"(password|passwd|secret|token|apikey|api_key|privatekey|private_key)", re.I)
SECRET_KEY_SAFE = re.compile(
    r"(arn|name|id|length|policy|rotation|manage|generate|exclude|require|kms|httptokens|validity|units|type|ttl)", re.I
)
DEPRECATED_RUNTIME = re.compile(
    r"^(python(2\.7|3\.[6-9])|nodejs(\d|1[0-8])(\.\d+|\.x)?|nodejs|java8|dotnet(core\d\.\d|[5-7]\.?\d?)|go1\.x|ruby(2\.\d|3\.2)|provided)$"
)


def finding(res, rtype, path, check, severity, message, fix) -> dict:
    return {
        "resource": res,
        "type": rtype,
        "path": path,
        "check": check,
        "severity": severity,
        "message": message,
        "fix": fix,
    }


def load_template(path: Path) -> dict:
    text = path.read_text(encoding="utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return json.loads(text)
    try:
        import yaml
    except ImportError as exc:
        raise ValueError(
            f"{path} looks like YAML; install PyYAML or convert with `cdk synth --json` / `cfn-flip`"
        ) from exc

    class Loader(yaml.SafeLoader):
        pass

    def construct(loader, tag_suffix, node):
        name = "Ref" if tag_suffix == "Ref" else f"Fn::{tag_suffix}"
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            if tag_suffix == "GetAtt" and isinstance(value, str):
                value = value.split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:
            value = loader.construct_mapping(node, deep=True)
        return {name: value}

    Loader.add_multi_constructor("!", construct)
    try:
        data = yaml.load(text, Loader=Loader)  # SafeLoader subclass: no arbitrary objects
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not a template")
    return data


def is_true(v) -> bool:
    return v is True or (isinstance(v, str) and v.lower() == "true")


def is_literal(v) -> bool:
    """A hard-coded string (not Ref/Fn::/dynamic reference)."""
    return isinstance(v, str) and v != "" and "{{resolve:" not in v


def as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{path}.{k}" if path else k, k, v
            yield from walk(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, f"{path}[{i}]")


def policy_statements(props: dict):
    docs = []
    if "PolicyDocument" in props:
        docs.append(("PolicyDocument", props["PolicyDocument"]))
    for i, pol in enumerate(props.get("Policies") or []):
        if isinstance(pol, dict):
            docs.append((f"Policies[{i}]", pol.get("PolicyDocument")))
    for where, doc in docs:
        if isinstance(doc, dict):
            for j, st in enumerate(as_list(doc.get("Statement"))):
                if isinstance(st, dict):
                    yield f"{where}.Statement[{j}]", st


def check_iam(name, rtype, props, add):
    for path, st in policy_statements(props):
        if st.get("Effect") != "Allow":
            continue
        actions = [a for a in as_list(st.get("Action")) if isinstance(a, str)]
        resources = as_list(st.get("Resource"))
        if "*" in actions:
            add(path, "cfn.iam_admin", "critical", 'Action "*" (full admin)', "List only the actions needed")
        for a in actions:
            if a.endswith(":*") and a != "*":
                add(path, "cfn.iam_service_wildcard", "high", f"{a} grants every action", "List specific actions")
        if "*" in resources and any(not re.search(r":(Get|List|Describe)", a) for a in actions if a != "*"):
            add(
                path,
                "cfn.iam_resource_wildcard",
                "medium",
                'write actions on Resource "*"',
                "Scope Resource with !GetAtt / !Sub ARNs (CDK grant* methods do this)",
            )
        if "NotAction" in st:
            add(path, "cfn.iam_not_action", "high", "Allow with NotAction", "Use an explicit Action list")
    for arn in as_list(props.get("ManagedPolicyArns")):
        if isinstance(arn, str) and arn.endswith(":policy/AdministratorAccess"):
            add(
                "ManagedPolicyArns",
                "cfn.iam_admin_managed",
                "high",
                "AdministratorAccess attached",
                "Use a scoped policy",
            )
    if rtype == "AWS::IAM::User":
        add("-", "cfn.iam_user", "medium", "IAM user (long-lived credentials)", "Use roles / IAM Identity Center")
    if rtype == "AWS::IAM::AccessKey":
        add("-", "cfn.iam_access_key", "high", "access key created in the template", "Use roles; never output keys")


def check_resource(name: str, res: dict, template: dict) -> list[dict]:
    rtype = res.get("Type", "")
    props = res.get("Properties") or {}
    cdk_path = (res.get("Metadata") or {}).get("aws:cdk:path", "")
    label = f"{name} ({cdk_path})" if cdk_path else name
    out: list[dict] = []

    def add(path, check, severity, message, fix):
        out.append(finding(label, rtype, path, check, severity, message, fix))

    policy = res.get("DeletionPolicy")
    if rtype in DATA_LOSS_TYPES and policy not in ("Retain", "RetainExceptOnCreate", "Snapshot"):
        add(
            "DeletionPolicy",
            "cfn.no_retain",
            "medium",
            f"DeletionPolicy is {policy or 'Delete (default)'}: deleting the stack or replacing the resource deletes the data",
            "Set DeletionPolicy and UpdateReplacePolicy to Retain (CDK: removalPolicy RETAIN)",
        )

    if rtype == "AWS::S3::Bucket":
        pab = props.get("PublicAccessBlockConfiguration") or {}
        keys = ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]
        if not all(is_true(pab.get(k)) for k in keys):
            add(
                "PublicAccessBlockConfiguration",
                "cfn.s3_public_access_block",
                "high",
                "Block Public Access not fully enabled on the bucket",
                "Set all four PublicAccessBlockConfiguration flags to true (CDK: BlockPublicAccess.BLOCK_ALL)",
            )
        if str(props.get("AccessControl", "")).startswith(("PublicRead", "AuthenticatedRead")):
            add(
                "AccessControl", "cfn.s3_public_acl", "critical", f"AccessControl {props['AccessControl']}", "Remove it"
            )
        if (props.get("VersioningConfiguration") or {}).get("Status") != "Enabled":
            add("VersioningConfiguration", "cfn.s3_versioning", "medium", "versioning off", "Enable versioning")
        if "BucketEncryption" not in props:
            add(
                "BucketEncryption",
                "cfn.s3_encryption",
                "low",
                "no BucketEncryption (S3 still applies SSE-S3)",
                "Declare SSE-S3 or SSE-KMS with BucketKeyEnabled for clarity",
            )
    elif rtype == "AWS::S3::BucketPolicy":
        stmts = as_list((props.get("PolicyDocument") or {}).get("Statement"))
        tls = any(
            isinstance(s, dict)
            and s.get("Effect") == "Deny"
            and "aws:SecureTransport" in json.dumps(s.get("Condition"))
            for s in stmts
        )
        for i, s in enumerate(stmts):
            if isinstance(s, dict) and s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"}):
                if not s.get("Condition"):
                    add(
                        f"PolicyDocument.Statement[{i}]",
                        "cfn.s3_public_policy",
                        "high",
                        "bucket policy allows Principal * without conditions",
                        "Use CloudFront Origin Access Control or name principals",
                    )
        if not tls:
            add("PolicyDocument", "cfn.s3_no_tls", "low", "no aws:SecureTransport deny", "CDK: enforceSSL true")
    elif rtype in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        in_cluster = rtype == "AWS::RDS::DBInstance" and "DBClusterIdentifier" in props
        if (
            not in_cluster
            and not is_true(props.get("StorageEncrypted"))
            and props.get("Engine") != "aurora-postgresql-serverless"
        ):
            add("StorageEncrypted", "cfn.rds_unencrypted", "high", "storage not encrypted", "StorageEncrypted: true")
        if is_true(props.get("PubliclyAccessible")):
            add("PubliclyAccessible", "cfn.rds_public", "critical", "database is publicly accessible", "Set false")
        brp = props.get("BackupRetentionPeriod")
        if not in_cluster and isinstance(brp, (int, str)) and str(brp).isdigit():
            if int(brp) == 0:
                add("BackupRetentionPeriod", "cfn.rds_no_backups", "high", "automated backups disabled", "Set 7-35")
            elif int(brp) < 7:
                add("BackupRetentionPeriod", "cfn.rds_short_backups", "low", f"backups kept {brp} days", "Use 7+")
        if not in_cluster and not is_true(props.get("DeletionProtection")):
            add("DeletionProtection", "cfn.rds_deletion_protection", "medium", "deletion protection off", "Set true")
        if rtype == "AWS::RDS::DBInstance" and not in_cluster and not is_true(props.get("MultiAZ")):
            add("MultiAZ", "cfn.rds_single_az", "low", "single-AZ instance", "MultiAZ: true for production")
        if is_literal(props.get("MasterUserPassword")):
            add(
                "MasterUserPassword",
                "cfn.literal_secret",
                "critical",
                "MasterUserPassword is a literal in the template (value not shown)",
                "Use ManageMasterUserPassword: true or {{resolve:secretsmanager:...}}; rotate the password",
            )
    elif rtype == "AWS::DynamoDB::Table":
        pitr = props.get("PointInTimeRecoverySpecification") or {}
        if not is_true(pitr.get("PointInTimeRecoveryEnabled")):
            add("PointInTimeRecoverySpecification", "cfn.ddb_no_pitr", "medium", "PITR off", "Enable PITR")
        if not is_true(props.get("DeletionProtectionEnabled")):
            add(
                "DeletionProtectionEnabled", "cfn.ddb_deletion_protection", "low", "deletion protection off", "Set true"
            )
    elif rtype in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress"):
        if rtype == "AWS::EC2::SecurityGroup":
            rules = props.get("SecurityGroupIngress") or []
        else:
            rules = [props]
        for i, r in enumerate(as_list(rules)):
            if not isinstance(r, dict):
                continue
            if r.get("CidrIp") == "0.0.0.0/0" or r.get("CidrIpv6") == "::/0":
                proto = str(r.get("IpProtocol"))
                lo, hi = r.get("FromPort", 0), r.get("ToPort", 65535)
                try:
                    lo, hi = int(lo), int(hi)
                except (TypeError, ValueError):
                    continue
                if proto == "-1" or any(lo <= p <= hi for p in ADMIN_DB_PORTS):
                    add(
                        f"SecurityGroupIngress[{i}]",
                        "cfn.sg_world_sensitive",
                        "critical",
                        f"{proto}/{lo if lo == hi else f'{lo}-{hi}'} open to the internet",
                        "Restrict to a security group or known CIDR; use SSM Session Manager for shell access",
                    )
                elif not (lo in (80, 443) and hi in (80, 443)):
                    add(
                        f"SecurityGroupIngress[{i}]",
                        "cfn.sg_world_port",
                        "medium",
                        f"{proto}/{lo if lo == hi else f'{lo}-{hi}'} open to the internet",
                        "Confirm it must be public",
                    )
    elif rtype in IAM_TYPES:
        check_iam(name, rtype, props, add)
    elif rtype == "AWS::Lambda::Function":
        rt = props.get("Runtime")
        if isinstance(rt, str) and DEPRECATED_RUNTIME.match(rt):
            add(
                "Runtime", "cfn.lambda_deprecated_runtime", "high", f"runtime {rt} is deprecated", "Upgrade the runtime"
            )
        env = ((props.get("Environment") or {}).get("Variables")) or {}
        bad = sorted(
            k for k, v in env.items() if SECRET_KEY.search(k) and not SECRET_KEY_SAFE.search(k) and is_literal(v)
        )
        if bad:
            add(
                "Environment.Variables",
                "cfn.literal_secret",
                "critical",
                "literal secrets in environment variables (values not shown): " + ", ".join(bad),
                "Read them from Secrets Manager/SSM at runtime; rotate the exposed values",
            )
    elif rtype == "AWS::Logs::LogGroup":
        if "RetentionInDays" not in props:
            add("RetentionInDays", "cfn.log_retention", "low", "logs never expire (cost)", "Set RetentionInDays")
    elif rtype == "AWS::EC2::Volume":
        if not is_true(props.get("Encrypted")):
            add("Encrypted", "cfn.ebs_unencrypted", "medium", "EBS volume not encrypted", "Encrypted: true")
        if props.get("VolumeType") == "gp2":
            add("VolumeType", "cfn.ebs_gp2", "low", "gp2 volume", "gp3 is about 20% cheaper with baseline 3000 IOPS")
    elif rtype == "AWS::EFS::FileSystem":
        if not is_true(props.get("Encrypted")):
            add("Encrypted", "cfn.efs_unencrypted", "medium", "EFS not encrypted at rest", "Encrypted: true")
    elif rtype == "AWS::EC2::LaunchTemplate":
        md = ((props.get("LaunchTemplateData") or {}).get("MetadataOptions")) or {}
        if md.get("HttpTokens") != "required":
            add(
                "LaunchTemplateData.MetadataOptions.HttpTokens",
                "cfn.imdsv1",
                "medium",
                "IMDSv2 not required (SSRF can read instance credentials)",
                "HttpTokens: required",
            )
    elif rtype == "AWS::KMS::Key":
        if props.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT" and not is_true(
            props.get("EnableKeyRotation")
        ):
            add("EnableKeyRotation", "cfn.kms_rotation", "low", "key rotation off", "EnableKeyRotation: true")
    elif rtype == "AWS::ElasticLoadBalancingV2::Listener":
        if props.get("Protocol") == "HTTP":
            actions = as_list(props.get("DefaultActions"))
            if not any(isinstance(a, dict) and a.get("Type") == "redirect" for a in actions):
                add("Protocol", "cfn.alb_http", "medium", "HTTP listener serves traffic", "Redirect HTTP to HTTPS")
    elif rtype == "AWS::CloudFront::Distribution":
        cfg = (props.get("DistributionConfig") or {}).get("DefaultCacheBehavior") or {}
        if cfg.get("ViewerProtocolPolicy") == "allow-all":
            add(
                "DefaultCacheBehavior",
                "cfn.cloudfront_http",
                "medium",
                "allow-all viewer protocol",
                "redirect-to-https",
            )
    elif rtype == "AWS::SQS::Queue":
        if "RedrivePolicy" not in props and not is_dlq(name, template):
            add(
                "RedrivePolicy",
                "cfn.sqs_no_dlq",
                "low",
                "no dead-letter queue",
                "Add a RedrivePolicy with maxReceiveCount",
            )

    # Literal secrets anywhere else in properties.
    if rtype not in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::Lambda::Function"):
        for path, key, value in walk(props):
            if SECRET_KEY.search(key) and not SECRET_KEY_SAFE.search(key) and is_literal(value) and len(value) >= 8:
                add(
                    path,
                    "cfn.literal_secret",
                    "critical",
                    f"{key} is a literal string (value not shown)",
                    "Use a NoEcho parameter, {{resolve:secretsmanager:...}} or a generated secret; rotate it",
                )
    return out


def is_dlq(name: str, template: dict) -> bool:
    for res in (template.get("Resources") or {}).values():
        rp = (res.get("Properties") or {}).get("RedrivePolicy")
        if rp and name in json.dumps(rp):
            return True
    return False


def review(template: dict) -> list[dict]:
    out = []
    for pname, p in (template.get("Parameters") or {}).items():
        if not isinstance(p, dict):
            continue
        if SECRET_KEY.search(pname) and not SECRET_KEY_SAFE.search(pname):
            if not is_true(p.get("NoEcho")):
                out.append(
                    finding(
                        pname,
                        "Parameter",
                        "NoEcho",
                        "cfn.param_no_echo",
                        "high",
                        "secret-looking parameter without NoEcho: true (shown in console and API)",
                        "Set NoEcho: true, or better use a dynamic reference to Secrets Manager",
                    )
                )
            if "Default" in p:
                out.append(
                    finding(
                        pname,
                        "Parameter",
                        "Default",
                        "cfn.param_secret_default",
                        "critical",
                        "secret-looking parameter has a Default value in the template (value not shown)",
                        "Remove the Default; rotate the value",
                    )
                )
    for name, res in (template.get("Resources") or {}).items():
        if isinstance(res, dict):
            out += check_resource(name, res, template)
    return out


def collect(paths: list[str]) -> list[Path]:
    files = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            files += sorted(path.rglob("*.template.json"))
            files += [f for f in sorted(path.rglob("*")) if f.suffix in (".yaml", ".yml", ".json", ".template")]
        else:
            files.append(path)
    seen, out = set(), []
    for f in files:
        if f not in seen and "node_modules" not in f.parts and f.name not in ("manifest.json", "tree.json", "cdk.json"):
            seen.add(f)
            out.append(f)
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Review CloudFormation / CDK synthesized templates for security, data-loss and cost risks. Offline.",
        epilog="CDK: run `cdk synth` and pass cdk.out/. Folders are searched for .json/.yaml/.yml/.template files.",
    )
    p.add_argument("paths", nargs="+", help="template files or folders (e.g. cdk.out)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low")
    args = p.parse_args(argv)
    rank = SEVERITIES.index
    report = []
    errors = 0
    for f in collect(args.paths):
        try:
            tpl = load_template(f)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            errors += 1
            continue
        if "Resources" not in tpl:
            continue  # not a CloudFormation template (e.g. asset manifest)
        for item in review(tpl):
            item["file"] = str(f)
            report.append(item)
        report.append({"file": str(f), "check": "_scanned", "severity": "info"})
    scanned = [r["file"] for r in report if r["check"] == "_scanned"]
    findings = [r for r in report if r["check"] != "_scanned"]
    if not scanned:
        print("error: no CloudFormation templates found", file=sys.stderr)
        return 2
    shown = [f for f in findings if rank(f["severity"]) >= rank(args.min_severity)]
    shown.sort(key=lambda f: (-rank(f["severity"]), f["file"], f["resource"]))
    if args.json:
        print(json.dumps({"templates": scanned, "findings": shown}, indent=2))
    else:
        for f in shown:
            print(
                f"[{f['severity'].upper()}] {f['check']} {f['resource']} {f['type']} {f['path']}: {f['message']}\n"
                f"    fix: {f['fix']}"
            )
        print(f"\n{len(scanned)} template(s), {len(shown)} findings")
    if errors:
        return 2
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
