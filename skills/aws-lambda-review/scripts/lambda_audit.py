#!/usr/bin/env python3
"""Review Lambda function configurations from saved AWS CLI output. Offline, read-only.

Inputs (files or folders of .json):
  * aws lambda list-functions                  {"Functions": [...]}
  * aws lambda get-function-configuration     {"FunctionName": ..., "Runtime": ...}
  * aws lambda get-function                    {"Configuration": {...}}
  * aws lambda get-policy (resource policy)    {"Policy": "<json string>"}  -- pass with --policy
    (name the file <function-name>.policy.json or pass several --policy files)

Environment variable VALUES are never printed, only their names.
It never calls AWS. Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# Reviewed 2026-11. Check https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
DEPRECATED = {
    "python2.7",
    "python3.6",
    "python3.7",
    "python3.8",
    "python3.9",
    "nodejs",
    "nodejs4.3",
    "nodejs6.10",
    "nodejs8.10",
    "nodejs10.x",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "nodejs18.x",
    "java8",
    "dotnetcore1.0",
    "dotnetcore2.0",
    "dotnetcore2.1",
    "dotnetcore3.1",
    "dotnet5.0",
    "dotnet6",
    "dotnet7",
    "go1.x",
    "ruby2.5",
    "ruby2.7",
    "ruby3.2",
    "provided",
}
ENDING_SOON = {"nodejs20.x", "python3.10", "dotnet8", "provided.al2", "java8.al2", "java11", "ruby3.3"}
SECRET_NAME = re.compile(
    r"(secret|passw(or)?d|pwd|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential|dsn|conn(ection)?_?str)",
    re.I,
)
SAFE_NAME = re.compile(r"(_arn|_name|_id|_region|_url_param|_param(eter)?|_secret_id|_ssm|_path)$", re.I)
NARROWING = {"aws:sourcearn", "aws:sourceaccount", "aws:principalorgid", "aws:sourcevpce"}


def as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def functions_from(data) -> list[dict]:
    if isinstance(data, list):
        return [f for d in data for f in functions_from(d)]
    if not isinstance(data, dict):
        return []
    if "Functions" in data:
        return [f for f in data["Functions"] if isinstance(f, dict)]
    if "Configuration" in data and isinstance(data["Configuration"], dict):
        return [data["Configuration"]]
    if "FunctionName" in data and ("Runtime" in data or "PackageType" in data):
        return [data]
    return []


def check_function(fn: dict) -> list[dict]:
    name = fn.get("FunctionName", "?")
    out = []

    def add(check, severity, message, fix):
        out.append({"function": name, "check": check, "severity": severity, "message": message, "fix": fix})

    runtime = fn.get("Runtime")
    if runtime in DEPRECATED:
        add(
            "lambda.deprecated_runtime",
            "high",
            f"runtime {runtime} is deprecated: no security patches, and updates to the function will be blocked",
            "Upgrade to a supported runtime (python3.13, nodejs22.x, java21, dotnet8 or later) and redeploy",
        )
    elif runtime in ENDING_SOON:
        add(
            "lambda.runtime_ending",
            "medium",
            f"runtime {runtime} is deprecated or close to deprecation (check the AWS runtime table)",
            "Plan the upgrade now; test on the newest runtime of the same language",
        )
    variables = ((fn.get("Environment") or {}).get("Variables")) or {}
    secretish = sorted(k for k in variables if SECRET_NAME.search(k) and not SAFE_NAME.search(k))
    if secretish:
        add(
            "lambda.secret_in_env",
            "high",
            "environment variables look like secrets (values not shown): " + ", ".join(secretish),
            "Store them in Secrets Manager or SSM Parameter Store (SecureString), pass only the name/ARN, "
            "read at init with caching; rotate values that were in plain env vars",
        )
    if (fn.get("Environment") or {}).get("Error"):
        add("lambda.env_error", "high", "environment has an Error (KMS decrypt failure?)", "Check the KMS key policy")
    if fn.get("State") == "Failed" or fn.get("LastUpdateStatus") == "Failed":
        add(
            "lambda.failed_state",
            "high",
            f"State {fn.get('State')} / LastUpdateStatus {fn.get('LastUpdateStatus')}: "
            f"{fn.get('StateReason') or fn.get('LastUpdateStatusReason') or ''}".strip(),
            "Fix the reason shown (often subnets without free IPs or a deleted role) and redeploy",
        )
    timeout = fn.get("Timeout", 3)
    memory = fn.get("MemorySize", 128)
    if timeout >= 900:
        add(
            "lambda.max_timeout",
            "low",
            "timeout is the 15-minute maximum; a stuck call bills the full 15 minutes",
            "Set the timeout to about 2-3x the observed p99 duration",
        )
    if timeout == 3:
        add("lambda.default_timeout", "info", "timeout is the 3 s default", "Confirm it fits the slowest dependency")
    if memory <= 128:
        add(
            "lambda.min_memory",
            "info",
            "128 MB also means the smallest CPU share; many functions are faster and cheaper at 512-1024 MB",
            "Measure with AWS Lambda Power Tuning",
        )
    if fn.get("PackageType", "Zip") == "Zip" and fn.get("Architectures", ["x86_64"]) == ["x86_64"]:
        add(
            "lambda.x86",
            "info",
            "x86_64; arm64 (Graviton) costs about 20% less per GB-second",
            "Switch to arm64 after checking native dependencies",
        )
    if (fn.get("TracingConfig") or {}).get("Mode", "PassThrough") == "PassThrough":
        add("lambda.no_tracing", "info", "X-Ray active tracing is off", "Enable it for request-path functions")
    if not (fn.get("DeadLetterConfig") or {}).get("TargetArn"):
        add(
            "lambda.no_dlq",
            "low",
            "no dead-letter queue; failed asynchronous invocations (S3, SNS, EventBridge) are dropped after retries",
            "For async triggers add an on-failure destination or DLQ (ignore for API/SQS-only functions)",
        )
    vpc = fn.get("VpcConfig") or {}
    if vpc.get("SubnetIds") and len(vpc["SubnetIds"]) == 1:
        add(
            "lambda.single_subnet",
            "medium",
            "VPC function in one subnet: one AZ outage stops it",
            "Use subnets in at least two AZs",
        )
    log_cfg = fn.get("LoggingConfig") or {}
    if log_cfg.get("ApplicationLogLevel") in ("DEBUG", "TRACE"):
        add(
            "lambda.debug_logs",
            "low",
            f"application log level {log_cfg['ApplicationLogLevel']}: log ingestion costs",
            "Use INFO or WARN in production",
        )
    if (fn.get("EphemeralStorage") or {}).get("Size", 512) > 512:
        add("lambda.ephemeral", "info", f"/tmp is {fn['EphemeralStorage']['Size']} MB (billed)", "Confirm it is needed")
    if not fn.get("Role"):
        add("lambda.no_role", "info", "no execution role in the input", "Review the role with aws-iam-policy-review")
    return out


def check_policy(name: str, data) -> list[dict]:
    policy = data
    if isinstance(data, dict) and isinstance(data.get("Policy"), str):
        policy = json.loads(data["Policy"])
    out = []
    for idx, stmt in enumerate(as_list((policy or {}).get("Statement"))):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        prin = stmt.get("Principal")
        public = prin == "*" or (isinstance(prin, dict) and "*" in as_list(prin.get("AWS")))
        conds = {}
        for block in (stmt.get("Condition") or {}).values():
            if isinstance(block, dict):
                conds.update({k.lower(): v for k, v in block.items()})
        sid = stmt.get("Sid") or f"#{idx}"
        if public and conds.get("lambda:functionurlauthtype") == "NONE":
            out.append(
                {
                    "function": name,
                    "check": "lambda.public_url",
                    "severity": "medium",
                    "message": f"statement {sid}: function URL with AuthType NONE, callable by anyone",
                    "fix": "Use AWS_IAM auth or put CloudFront/API Gateway with auth and throttling in front",
                }
            )
        elif public and not (set(conds) & NARROWING):
            out.append(
                {
                    "function": name,
                    "check": "lambda.public_invoke",
                    "severity": "high",
                    "message": f"statement {sid}: any principal can invoke the function",
                    "fix": "Name the principal and add aws:SourceArn / aws:SourceAccount",
                }
            )
        svc = prin.get("Service") if isinstance(prin, dict) else None
        if svc and not (set(conds) & NARROWING):
            out.append(
                {
                    "function": name,
                    "check": "lambda.service_no_source",
                    "severity": "medium",
                    "message": f"statement {sid}: {svc} may invoke without aws:SourceArn/SourceAccount (confused deputy)",
                    "fix": "Add aws:SourceArn (the bucket, topic or rule) and aws:SourceAccount",
                }
            )
    return out


def load(paths: list[str]) -> tuple[list[tuple[str, object]], list[str]]:
    out, errors = [], []
    for p in paths:
        path = Path(p)
        files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
        for f in files:
            try:
                out.append((str(f), json.loads(f.read_text(encoding="utf-8-sig"))))
            except (OSError, ValueError) as exc:
                errors.append(f"{f}: {exc}")
    return out, errors


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Review Lambda configurations (runtime, secrets in env vars, timeouts, memory, arch, DLQ, VPC, "
        "resource policies) from saved aws lambda outputs. Offline.",
        epilog="Example: aws lambda list-functions > functions.json && %(prog)s functions.json",
    )
    p.add_argument("paths", nargs="+", help="list-functions / get-function(-configuration) JSON files or folders")
    p.add_argument("--policy", action="append", default=[], help="get-policy output; file name <function>.policy.json")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info")
    args = p.parse_args(argv)
    docs, errors = load(args.paths)
    pol_docs, pol_errors = load(args.policy)
    for e in errors + pol_errors:
        print(f"error: {e}", file=sys.stderr)
    functions = []
    for src, data in docs:
        if isinstance(data, dict) and "Policy" in data and src.endswith(".policy.json"):
            pol_docs.append((src, data))
            continue
        functions += functions_from(data)
    if not functions and not pol_docs:
        print("error: no Lambda function configurations found", file=sys.stderr)
        return 2
    findings = [f for fn in functions for f in check_function(fn)]
    for src, data in pol_docs:
        try:
            findings += check_policy(Path(src).name.replace(".policy.json", ""), data)
        except ValueError as exc:
            print(f"error: {src}: {exc}", file=sys.stderr)
            return 2
    rank = SEVERITIES.index
    shown = [f for f in findings if rank(f["severity"]) >= rank(args.min_severity)]
    shown.sort(key=lambda f: (-rank(f["severity"]), f["function"]))
    if args.json:
        print(json.dumps({"functions": len(functions), "findings": shown}, indent=2))
    else:
        for f in shown:
            print(f"[{f['severity'].upper()}] {f['check']} {f['function']}: {f['message']}\n    fix: {f['fix']}")
        print(f"\n{len(functions)} functions, {len(shown)} findings")
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
