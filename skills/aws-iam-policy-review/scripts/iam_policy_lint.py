#!/usr/bin/env python3
"""Lint AWS IAM policy JSON for least-privilege problems. Offline, read-only.

Accepts files or folders containing any of these shapes:
  * a policy document               {"Version": ..., "Statement": [...]}
  * aws iam get-policy-version       {"PolicyVersion": {"Document": ...}}
  * aws iam get-role-policy / get-user-policy / get-group-policy  {"PolicyDocument": ...}
  * aws iam get-role                 {"Role": {"AssumeRolePolicyDocument": ...}}
  * aws iam get-account-authorization-details (users, groups, roles, managed policies)
  * aws s3api get-bucket-policy / aws lambda get-policy  {"Policy": "<json string>"}

Documents may be JSON objects, JSON strings or URL-encoded JSON strings.
It never calls AWS and never needs credentials.

Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# Actions that let a principal raise its own privileges when allowed on broad resources.
PRIVESC_ACTIONS = [
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:AddUserToGroup",
    "iam:CreateUser",
    "iam:CreateRole",
    "iam:PassRole",
    "lambda:UpdateFunctionCode",
    "lambda:CreateFunction",
    "ec2:RunInstances",
    "cloudformation:CreateStack",
    "glue:CreateDevEndpoint",
    "ssm:SendCommand",
    "sts:AssumeRole",
]
# Data-access actions that deserve a resource scope.
SENSITIVE_ACTIONS = [
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "kms:Decrypt",
    "s3:GetObject",
    "s3:DeleteObject",
    "s3:PutObject",
    "dynamodb:Scan",
    "dynamodb:DeleteTable",
    "rds:DeleteDBInstance",
]
READ_PREFIXES = ("get", "list", "describe", "head", "batchget", "view", "lookup", "search", "query", "scan")
# Conditions that narrow a public principal to something you control.
NARROWING_CONDITION_KEYS = {
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourceowner",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:resourceorgid",
    "aws:sourceorgid",
    "aws:calledvia",
    "lambda:functionurlauthtype",
}
OIDC_SUB_KEYS = {
    "token.actions.githubusercontent.com": "token.actions.githubusercontent.com:sub",
    "gitlab.com": "gitlab.com:sub",
    "app.terraform.io": "app.terraform.io:sub",
}
MANAGED_POLICY_LIMIT = 6144


class Finding:
    __slots__ = ("check", "fix", "message", "policy", "severity", "source", "statement")

    def __init__(self, source, policy, statement, check, severity, message, fix):
        self.source = source
        self.policy = policy
        self.statement = statement
        self.check = check
        self.severity = severity
        self.message = message
        self.fix = fix

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def decode_document(doc):
    """Return a policy dict from a dict, JSON string or URL-encoded JSON string."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        for candidate in (doc, unquote(doc)):
            try:
                value = json.loads(candidate)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    return None


def extract_policies(data, source: str) -> list[tuple[str, str, dict]]:
    """Return (name, kind, document) tuples. kind is identity, trust or resource."""
    out: list[tuple[str, str, dict]] = []

    def add(name, kind, doc):
        d = decode_document(doc)
        if d is not None:
            out.append((name, kind, d))

    if isinstance(data, list):
        for i, item in enumerate(data):
            for name, kind, doc in extract_policies(item, source):
                out.append((name if name != source else f"{source}[{i}]", kind, doc))
        return out
    if not isinstance(data, dict):
        return out
    if "Statement" in data:
        kind = "resource" if any(isinstance(s, dict) and "Principal" in s for s in as_list(data["Statement"])) else ""
        if kind and any(
            isinstance(s, dict) and "sts:assumerole" in " ".join(as_list(s.get("Action"))).lower()
            for s in as_list(data["Statement"])
        ):
            kind = "trust"
        out.append((source, kind or "identity", data))
        return out
    if "PolicyVersion" in data:
        add(source, "identity", data["PolicyVersion"].get("Document"))
    if "PolicyDocument" in data:
        add(data.get("PolicyName", source), "identity", data["PolicyDocument"])
    if "Policy" in data and isinstance(data["Policy"], str):
        add(source, "resource", data["Policy"])
    if "Role" in data and isinstance(data["Role"], dict):
        role = data["Role"]
        add(f"role/{role.get('RoleName', '?')} trust", "trust", role.get("AssumeRolePolicyDocument"))
    # get-account-authorization-details
    for key, label, inline_key in (
        ("UserDetailList", "user", "UserPolicyList"),
        ("GroupDetailList", "group", "GroupPolicyList"),
        ("RoleDetailList", "role", "RolePolicyList"),
    ):
        for entity in data.get(key) or []:
            ename = entity.get(f"{label.capitalize()}Name", "?")
            for p in entity.get(inline_key) or []:
                add(f"{label}/{ename} inline {p.get('PolicyName', '?')}", "identity", p.get("PolicyDocument"))
            if label == "role":
                add(f"role/{ename} trust", "trust", entity.get("AssumeRolePolicyDocument"))
    for pol in data.get("Policies") or []:
        if pol.get("Arn", "").startswith("arn:aws:iam::aws:policy/"):
            continue  # AWS managed: report attachment, not content
        for ver in pol.get("PolicyVersionList") or []:
            if ver.get("IsDefaultVersion"):
                add(f"managed/{pol.get('PolicyName', '?')}", "identity", ver.get("Document"))
    return out


def action_matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def is_read_only(action: str) -> bool:
    if ":" not in action:
        return False
    verb = action.split(":", 1)[1].lower()
    return verb != "*" and verb.startswith(READ_PREFIXES) and "*" not in verb[:3]


def condition_keys(stmt: dict) -> set[str]:
    keys = set()
    cond = stmt.get("Condition")
    if isinstance(cond, dict):
        for block in cond.values():
            if isinstance(block, dict):
                keys.update(k.lower() for k in block)
    return keys


def principal_values(principal) -> list[tuple[str, str]]:
    if principal == "*":
        return [("AWS", "*")]
    out = []
    if isinstance(principal, dict):
        for ptype, vals in principal.items():
            out += [(ptype, str(v)) for v in as_list(vals)]
    return out


def lint_document(doc: dict, source: str, name: str, kind: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(stmt_label, check, severity, message, fix):
        findings.append(Finding(source, name, stmt_label, check, severity, message, fix))

    version = doc.get("Version")
    if version != "2012-10-17":
        add(
            "-",
            "iam.version",
            "low",
            f"Version is {version!r}; policy variables such as ${{aws:username}} only work with 2012-10-17",
            'Set "Version": "2012-10-17"',
        )
    statements = as_list(doc.get("Statement"))
    if not statements:
        add("-", "iam.empty", "low", "policy has no statements", "Remove the policy or add statements")
    compact = len(json.dumps(doc, separators=(",", ":")))
    if kind == "identity" and compact > MANAGED_POLICY_LIMIT:
        add(
            "-",
            "iam.size",
            "info",
            f"{compact} characters without whitespace; customer managed policies are limited to {MANAGED_POLICY_LIMIT}",
            "Split by job function or use fewer, scoped wildcards",
        )
    sids: dict[str, int] = {}
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            add(str(idx), "iam.invalid", "high", "statement is not an object", "Fix the JSON structure")
            continue
        label = stmt.get("Sid") or f"#{idx}"
        if stmt.get("Sid"):
            sids[stmt["Sid"]] = sids.get(stmt["Sid"], 0) + 1
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            add(label, "iam.invalid", "high", f"Effect must be Allow or Deny, got {effect!r}", "Fix Effect")
            continue
        if effect == "Deny":
            cond = stmt.get("Condition") or {}
            if isinstance(cond, dict) and "aws:multifactorauthpresent" in {k.lower() for k in (cond.get("Bool") or {})}:
                add(
                    label,
                    "iam.mfa_bool",
                    "low",
                    "Deny uses Bool aws:MultiFactorAuthPresent; the key is absent for access keys, so the deny is skipped",
                    'Use "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}',
                )
            continue
        actions = [str(a) for a in as_list(stmt.get("Action"))]
        resources = [str(r) for r in as_list(stmt.get("Resource"))]
        conds = condition_keys(stmt)
        has_condition = bool(conds)
        star_resource = "*" in resources

        if "NotAction" in stmt:
            add(
                label,
                "iam.not_action_allow",
                "high",
                "Allow with NotAction grants every action except the listed ones, including future services",
                "Replace with an explicit Action list",
            )
        if "NotResource" in stmt:
            add(
                label,
                "iam.not_resource_allow",
                "medium",
                "Allow with NotResource grants access to every resource except the listed ones",
                "List the allowed resources in Resource instead",
            )
        if "*" in actions or "*:*" in actions:
            sev = "critical" if star_resource and not has_condition else "high"
            add(
                label,
                "iam.admin",
                sev,
                'Action "*" grants full administrator access' + (" on all resources" if star_resource else ""),
                "Grant only the actions this workload calls (use IAM Access Analyzer policy generation from CloudTrail)",
            )
        else:
            for a in actions:
                if a.endswith(":*"):
                    add(
                        label,
                        "iam.service_wildcard",
                        "high" if star_resource else "medium",
                        f"{a} grants every current and future action of the service",
                        f"List the specific {a.split(':')[0]} actions needed",
                    )
                elif "*" in a:
                    add(
                        label,
                        "iam.action_wildcard",
                        "low",
                        f"{a} is a wildcard; check that every matching action is intended",
                        "Prefer explicit actions, especially for write and permissions-management verbs",
                    )
        # Privilege escalation and sensitive data actions on broad resources.
        if star_resource or any(r.endswith(":*") or r == "arn:aws:iam::*:role/*" for r in resources):
            esc = sorted({p for p in PRIVESC_ACTIONS for a in actions if action_matches(a, p)})
            if esc and "*" not in actions:
                add(
                    label,
                    "iam.privesc",
                    "high",
                    "privilege-escalation capable actions on all resources: " + ", ".join(esc),
                    "Scope Resource to specific ARNs; for iam:PassRole add an iam:PassedToService condition",
                )
            sens = sorted({p for p in SENSITIVE_ACTIONS for a in actions if action_matches(a, p)})
            if sens and "*" not in actions and not has_condition:
                add(
                    label,
                    "iam.sensitive_wildcard_resource",
                    "medium",
                    'data-access actions on Resource "*": ' + ", ".join(sens),
                    "Limit Resource to the secrets, keys, buckets or tables the workload owns",
                )
            sens_hit = {a for a in actions for x in SENSITIVE_ACTIONS if action_matches(a, x)}
            writes = [a for a in actions if a != "*" and not is_read_only(a) and a not in sens_hit]
            if star_resource and writes and not esc and not has_condition and not any(a.endswith(":*") for a in writes):
                add(
                    label,
                    "iam.resource_wildcard",
                    "medium",
                    'write actions on Resource "*": ' + ", ".join(sorted(writes)[:8]),
                    "Scope Resource to ARNs (or add conditions such as aws:ResourceTag) where the service supports it",
                )
        # Principals (resource and trust policies).
        if "Principal" in stmt or "NotPrincipal" in stmt:
            if "NotPrincipal" in stmt:
                add(
                    label,
                    "iam.not_principal_allow",
                    "high",
                    "Allow with NotPrincipal allows everyone except the listed principals",
                    "Use Principal with explicit accounts or roles",
                )
            narrowed = bool(conds & NARROWING_CONDITION_KEYS)
            for ptype, value in principal_values(stmt.get("Principal")):
                if value == "*" and ptype in ("AWS", "*"):
                    if not narrowed:
                        add(
                            label,
                            "iam.public_principal",
                            "critical",
                            'Principal "*" without a narrowing condition: anyone on the internet or any AWS account',
                            "Name the account or role, or add aws:PrincipalOrgID / aws:SourceArn / aws:SourceVpce",
                        )
                    else:
                        add(
                            label,
                            "iam.public_principal_conditioned",
                            "info",
                            'Principal "*" narrowed by condition keys: ' + ", ".join(sorted(conds)),
                            "Confirm the condition values are your own accounts, VPC endpoints or ARNs",
                        )
                if ptype == "Federated" and kind == "trust":
                    provider = value.split("oidc-provider/")[-1]
                    sub_key = OIDC_SUB_KEYS.get(provider)
                    if sub_key and sub_key not in conds:
                        add(
                            label,
                            "iam.oidc_no_sub",
                            "critical",
                            f"OIDC trust for {provider} without a {sub_key} condition: any repository on that platform can assume the role",
                            f'Add "StringLike": {{"{sub_key}": "repo:OWNER/REPO:ref:refs/heads/main"}} (and an :aud check)',
                        )
                if ptype == "AWS" and kind == "trust" and re.match(r"^(arn:aws:iam::)?\d{12}(:root)?$", value):
                    if "sts:externalid" not in conds and "aws:principalorgid" not in conds:
                        add(
                            label,
                            "iam.trust_account_root",
                            "low",
                            f"trust allows every principal in account {value.split(':')[-2] if ':' in value else value} that has sts:AssumeRole",
                            "Trust specific role ARNs; for third parties require sts:ExternalId",
                        )
    for sid, count in sids.items():
        if count > 1:
            add(sid, "iam.duplicate_sid", "low", f"Sid {sid!r} is used {count} times", "Make every Sid unique")
    return findings


BROAD_MANAGED = {
    "AdministratorAccess": "critical",
    "PowerUserAccess": "high",
    "IAMFullAccess": "high",
    "AmazonS3FullAccess": "medium",
    "AmazonDynamoDBFullAccess": "medium",
    "AmazonEC2FullAccess": "medium",
    "SecretsManagerReadWrite": "medium",
}


def attachment_findings(data, source: str) -> list[Finding]:
    """Broad AWS managed policies attached to users, groups and roles (authorization details)."""
    out: list[Finding] = []
    if not isinstance(data, dict):
        return out
    for key, label in (("UserDetailList", "user"), ("GroupDetailList", "group"), ("RoleDetailList", "role")):
        for entity in data.get(key) or []:
            ename = entity.get(f"{label.capitalize()}Name", "?")
            for att in entity.get("AttachedManagedPolicies") or []:
                pname = att.get("PolicyName", "")
                arn = att.get("PolicyArn", "")
                if arn.startswith("arn:aws:iam::aws:policy/") and pname in BROAD_MANAGED:
                    if label == "role" and entity.get("Path", "/").startswith("/aws-service-role/"):
                        continue
                    out.append(
                        Finding(
                            source,
                            f"{label}/{ename}",
                            "-",
                            "iam.broad_managed_policy",
                            BROAD_MANAGED[pname],
                            f"AWS managed policy {pname} is attached",
                            "Replace with a customer managed policy scoped to what this principal does",
                        )
                    )
    return out


def load_inputs(paths: list[str]) -> tuple[list[tuple[str, object]], list[str]]:
    docs, errors = [], []
    for p in paths:
        if p == "-":
            try:
                docs.append(("stdin", json.loads(sys.stdin.read())))
            except ValueError as exc:
                errors.append(f"stdin: invalid JSON: {exc}")
            continue
        path = Path(p)
        files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
        for f in files:
            try:
                docs.append((str(f), json.loads(f.read_text(encoding="utf-8-sig"))))
            except (OSError, ValueError) as exc:
                errors.append(f"{f}: {exc}")
    return docs, errors


def lint_paths(paths: list[str]) -> tuple[list[Finding], int, list[str]]:
    docs, errors = load_inputs(paths)
    findings: list[Finding] = []
    count = 0
    for source, data in docs:
        policies = extract_policies(data, source)
        attached = attachment_findings(data, source)
        findings += attached
        if not policies and not attached:
            errors.append(f"{source}: no IAM policy document found")
        for name, kind, doc in policies:
            count += 1
            findings += lint_document(doc, source, name, kind)
    return findings, count, errors


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Lint IAM policy JSON (identity, trust and resource policies) for least privilege. Offline.",
        epilog="Example: aws iam get-account-authorization-details > auth.json && %(prog)s auth.json --fail-on high",
    )
    p.add_argument("paths", nargs="+", help="policy JSON files or folders, or - for stdin")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 at this severity (default high)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this")
    args = p.parse_args(argv)
    findings, count, errors = lint_paths(args.paths)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if count == 0:
        return 2
    rank = SEVERITIES.index
    shown = [f for f in findings if rank(f.severity) >= rank(args.min_severity)]
    shown.sort(key=lambda f: (-rank(f.severity), f.policy, f.statement))
    if args.json:
        print(json.dumps({"policies": count, "findings": [f.as_dict() for f in shown]}, indent=2))
    else:
        for f in shown:
            print(f"[{f.severity.upper()}] {f.check} {f.policy} stmt {f.statement}: {f.message}\n    fix: {f.fix}")
        by = {s: sum(1 for f in shown if f.severity == s) for s in reversed(SEVERITIES)}
        detail = ", ".join(f"{k} {v}" for k, v in by.items() if v)
        print(f"\n{count} policies, {len(shown)} findings" + (f" ({detail})" if detail else ""))
    return 1 if any(rank(f.severity) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
