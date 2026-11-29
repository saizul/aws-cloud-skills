#!/usr/bin/env python3
"""Audit one S3 bucket's security settings from saved AWS CLI output. Offline, read-only.

Put the outputs of these commands in one folder (missing files are reported as "not checked"):

  policy.json              aws s3api get-bucket-policy --bucket B
  public-access-block.json aws s3api get-public-access-block --bucket B
  acl.json                 aws s3api get-bucket-acl --bucket B
  ownership.json           aws s3api get-bucket-ownership-controls --bucket B
  encryption.json          aws s3api get-bucket-encryption --bucket B
  versioning.json          aws s3api get-bucket-versioning --bucket B
  logging.json             aws s3api get-bucket-logging --bucket B
  lifecycle.json           aws s3api get-bucket-lifecycle-configuration --bucket B
  account-pab.json         aws s3control get-public-access-block --account-id ACCOUNT  (optional)

It never calls AWS and never needs credentials.
Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
FILES = {
    "policy": "policy.json",
    "pab": "public-access-block.json",
    "acl": "acl.json",
    "ownership": "ownership.json",
    "encryption": "encryption.json",
    "versioning": "versioning.json",
    "logging": "logging.json",
    "lifecycle": "lifecycle.json",
    "account_pab": "account-pab.json",
}
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "everyone (AllUsers)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "any AWS account (AuthenticatedUsers)",
}
NARROWING_KEYS = {
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:userid",
    "s3:dataaccesspointaccount",
    "s3:dataaccesspointarn",
}
PAB_KEYS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
READ_ACTIONS = ("s3:get", "s3:list")


def as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def finding(check, severity, message, fix) -> dict:
    return {"check": check, "severity": severity, "message": message, "fix": fix}


def load_policy(data):
    if isinstance(data, dict) and isinstance(data.get("Policy"), str):
        return json.loads(data["Policy"])
    return data


def cond_keys(stmt: dict) -> set[str]:
    out = set()
    for block in (stmt.get("Condition") or {}).values():
        if isinstance(block, dict):
            out.update(k.lower() for k in block)
    return out


def principals(stmt: dict) -> list[str]:
    p = stmt.get("Principal")
    if p == "*":
        return ["*"]
    vals = []
    if isinstance(p, dict):
        for k, v in p.items():
            if k in ("AWS", "*"):
                vals += [str(x) for x in as_list(v)]
    return vals


def account_of(principal: str) -> str | None:
    m = re.match(r"^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::|$)", principal)
    return m.group(1) if m else None


def check_policy(policy: dict, account_id: str | None) -> list[dict]:
    out = []
    tls_deny = False
    for idx, stmt in enumerate(as_list(policy.get("Statement"))):
        if not isinstance(stmt, dict):
            continue
        sid = stmt.get("Sid") or f"#{idx}"
        shown = [str(a) for a in as_list(stmt.get("Action"))]
        actions = [a.lower() for a in shown]
        cond = stmt.get("Condition") or {}
        if stmt.get("Effect") == "Deny":
            for op, block in cond.items():
                if op.startswith("Bool") and isinstance(block, dict):
                    for k, v in block.items():
                        if k.lower() == "aws:securetransport" and str(v).lower() == "false":
                            tls_deny = True
            continue
        if stmt.get("Effect") != "Allow":
            continue
        keys = cond_keys(stmt)
        narrowed = bool(keys & NARROWING_KEYS)
        prins = principals(stmt)
        if "*" in prins and not narrowed:
            writes = [a for a in shown if not a.lower().startswith(READ_ACTIONS)]
            if writes:
                out.append(
                    finding(
                        "s3.public_write",
                        "critical",
                        f"statement {sid} lets anyone run {', '.join(writes)}",
                        "Remove the statement; grant write access to named roles only",
                    )
                )
            else:
                out.append(
                    finding(
                        "s3.public_read",
                        "high",
                        f"statement {sid} lets anyone run {', '.join(shown) or 'actions'}",
                        "Serve public content through CloudFront with Origin Access Control and keep the bucket private",
                    )
                )
        elif "*" in prins:
            out.append(
                finding(
                    "s3.conditioned_public",
                    "info",
                    f"statement {sid} uses Principal * narrowed by {', '.join(sorted(keys & NARROWING_KEYS))}",
                    "Confirm the condition values are your own VPC endpoints, org or ARNs",
                )
            )
        if "s3:*" in actions and "*" not in prins:
            out.append(
                finding(
                    "s3.full_access_grant",
                    "low",
                    f"statement {sid} grants s3:* to {', '.join(prins) or 'a service principal'}",
                    "Grant the specific actions needed (GetObject, PutObject, ListBucket)",
                )
            )
        if account_id:
            others = sorted({a for a in (account_of(p) for p in prins) if a and a != account_id})
            if others:
                out.append(
                    finding(
                        "s3.cross_account",
                        "medium",
                        f"statement {sid} grants access to other accounts: {', '.join(others)}",
                        "Confirm each account is expected; prefer aws:PrincipalOrgID for your organisation",
                    )
                )
    if not tls_deny:
        out.append(
            finding(
                "s3.no_tls_deny",
                "medium",
                "no Deny statement for aws:SecureTransport false; plain HTTP requests are accepted",
                "Add the DenyInsecureTransport statement from references/policies.md",
            )
        )
    return out


def check_pab(data: dict, label: str) -> list[dict]:
    cfg = data.get("PublicAccessBlockConfiguration", data)
    off = [k for k in PAB_KEYS if cfg.get(k) is not True]
    if off:
        return [
            finding(
                f"s3.{label}_pab_off",
                "high" if label == "bucket" else "medium",
                f"{label} Block Public Access settings not enabled: {', '.join(off)}",
                "Enable all four settings unless the bucket must be public (then document why)",
            )
        ]
    return []


def check_acl(data: dict) -> list[dict]:
    out = []
    for g in data.get("Grants") or []:
        uri = (g.get("Grantee") or {}).get("URI", "")
        if uri in PUBLIC_GROUPS:
            out.append(
                finding(
                    "s3.public_acl",
                    "critical",
                    f"ACL grants {g.get('Permission')} to {PUBLIC_GROUPS[uri]}",
                    "Remove the grant and set Object Ownership to BucketOwnerEnforced (disables ACLs)",
                )
            )
        if uri.endswith("/s3/LogDelivery"):
            out.append(
                finding(
                    "s3.log_delivery_acl",
                    "info",
                    "ACL grants the legacy LogDelivery group; server access logging can use a bucket policy instead",
                    "Switch log delivery to a bucket policy for logging.s3.amazonaws.com, then disable ACLs",
                )
            )
    return out


def check_ownership(data: dict) -> list[dict]:
    rules = (data.get("OwnershipControls") or {}).get("Rules") or []
    mode = rules[0].get("ObjectOwnership") if rules else None
    if mode != "BucketOwnerEnforced":
        return [
            finding(
                "s3.acls_enabled",
                "low",
                f"Object Ownership is {mode or 'not set'}; ACLs are still evaluated",
                "Set Object Ownership to BucketOwnerEnforced",
            )
        ]
    return []


def check_encryption(data: dict) -> list[dict]:
    rules = (data.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []
    if not rules:
        return [
            finding(
                "s3.no_default_encryption_config",
                "low",
                "no default encryption configuration returned; S3 still applies SSE-S3 to new objects",
                "Set SSE-KMS with a customer managed key if you need key policies or audit of key use",
            )
        ]
    out = []
    algo = (rules[0].get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm", "")
    if algo.startswith("aws:kms") and not rules[0].get("BucketKeyEnabled"):
        out.append(
            finding(
                "s3.no_bucket_key",
                "low",
                "SSE-KMS without S3 Bucket Keys: every object request calls KMS (cost and throttling)",
                "Enable BucketKeyEnabled",
            )
        )
    if algo == "AES256":
        out.append(
            finding(
                "s3.sse_s3",
                "info",
                "SSE-S3 (AES256) default encryption",
                "Fine for most data; use SSE-KMS when you need key-level access control or CloudTrail key usage",
            )
        )
    return out


def check_versioning(data: dict) -> list[dict]:
    if data.get("Status") != "Enabled":
        return [
            finding(
                "s3.versioning_off",
                "medium",
                f"versioning is {data.get('Status', 'never enabled')}; deleted or overwritten objects cannot be recovered",
                "Enable versioning plus a lifecycle rule that expires noncurrent versions",
            )
        ]
    return []


def check_lifecycle(data: dict, versioning: dict | None) -> list[dict]:
    rules = [r for r in data.get("Rules") or [] if r.get("Status") == "Enabled"]
    out = []
    if not any("AbortIncompleteMultipartUpload" in r for r in rules):
        out.append(
            finding(
                "s3.no_abort_multipart",
                "low",
                "no lifecycle rule aborts incomplete multipart uploads (hidden storage cost)",
                "Add AbortIncompleteMultipartUpload with DaysAfterInitiation 7",
            )
        )
    if versioning and versioning.get("Status") == "Enabled":
        if not any("NoncurrentVersionExpiration" in r for r in rules):
            out.append(
                finding(
                    "s3.noncurrent_kept_forever",
                    "low",
                    "versioning is on but noncurrent versions never expire",
                    "Add NoncurrentVersionExpiration (for example 30-90 days)",
                )
            )
    return out


def audit(inputs: dict, account_id: str | None = None) -> tuple[list[dict], list[str]]:
    """inputs maps keys of FILES to parsed JSON (or None when not provided)."""
    out: list[dict] = []
    not_checked = [k for k, v in inputs.items() if v is None]
    if inputs.get("policy") is not None:
        out += check_policy(load_policy(inputs["policy"]), account_id)
    if inputs.get("pab") is not None:
        out += check_pab(inputs["pab"], "bucket")
    if inputs.get("account_pab") is not None:
        out += check_pab(inputs["account_pab"], "account")
    if inputs.get("acl") is not None:
        out += check_acl(inputs["acl"])
    if inputs.get("ownership") is not None:
        out += check_ownership(inputs["ownership"])
    if inputs.get("encryption") is not None:
        out += check_encryption(inputs["encryption"])
    if inputs.get("versioning") is not None:
        out += check_versioning(inputs["versioning"])
    if inputs.get("logging") is not None and not inputs["logging"].get("LoggingEnabled"):
        out.append(
            finding(
                "s3.no_access_logging",
                "low",
                "server access logging is off",
                "Enable server access logging or CloudTrail S3 data events for buckets with sensitive data",
            )
        )
    if inputs.get("lifecycle") is not None:
        out += check_lifecycle(inputs["lifecycle"], inputs.get("versioning"))
    return out, not_checked


def read_json(path: Path):
    text = path.read_text(encoding="utf-8-sig").strip()
    return json.loads(text) if text else {}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Audit an S3 bucket from saved aws s3api outputs (policy, Block Public Access, ACL, "
        "ownership, encryption, versioning, logging, lifecycle). Offline.",
        epilog="File names expected in DIR: " + ", ".join(FILES.values()),
    )
    p.add_argument("dir", nargs="?", help="folder with the saved CLI outputs")
    for key, fname in FILES.items():
        p.add_argument(f"--{key.replace('_', '-')}", metavar="FILE", help=f"path to {fname} (overrides DIR)")
    p.add_argument("--bucket", default="", help="bucket name for the report")
    p.add_argument("--account-id", help="your 12-digit account id, to flag cross-account principals")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 at this severity (default high)")
    args = p.parse_args(argv)
    inputs: dict = {}
    try:
        for key, fname in FILES.items():
            explicit = getattr(args, key)
            path = Path(explicit) if explicit else (Path(args.dir) / fname if args.dir else None)
            inputs[key] = read_json(path) if path and path.is_file() else None
            if explicit and not Path(explicit).is_file():
                raise OSError(f"{explicit} not found")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if all(v is None for v in inputs.values()):
        print("error: no input files found; see --help for the expected names", file=sys.stderr)
        return 2
    findings, not_checked = audit(inputs, args.account_id)
    rank = SEVERITIES.index
    findings.sort(key=lambda f: -rank(f["severity"]))
    if args.json:
        print(json.dumps({"bucket": args.bucket, "findings": findings, "not_checked": not_checked}, indent=2))
    else:
        print(f"Bucket {args.bucket or '(unnamed)'}")
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['check']}: {f['message']}\n    fix: {f['fix']}")
        if not findings:
            print("no findings")
        if not_checked:
            print("not checked (file missing): " + ", ".join(FILES[k] for k in not_checked))
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
