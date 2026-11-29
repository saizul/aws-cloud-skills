#!/usr/bin/env python3
"""Plan, generate and audit CloudWatch alarms. Offline, read-only.

Subcommands:
  generate INVENTORY        print a CloudFormation template (YAML or JSON) with a baseline
                            alarm set for the resources in INVENTORY, wired to an SNS topic
  audit ALARMS [--inventory INVENTORY]
                            check saved `aws cloudwatch describe-alarms` output: alarms that
                            notify nobody, disabled actions, INSUFFICIENT_DATA, noisy settings,
                            and (with an inventory) resources that have no baseline alarm

INVENTORY is a small JSON file you write (see references/inventory.md):
  {"lambda": [{"name": "orders-api", "timeout_seconds": 10}], "alb": ["app/web/50dc6c495c0c9188"],
   "rds": ["prod-db"], "sqs": ["orders"], "sqs_dlq": ["orders-dlq"], "ec2": ["i-0abc..."],
   "dynamodb": ["orders"], "apigateway": ["orders-api"]}

It never calls AWS. Exit codes: 0 = ok, 1 = findings at or above --fail-on, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
GIB = 1024**3

# kind -> list of alarm specs. threshold may be a callable(item) for resource-specific values.
CATALOG: dict[str, dict] = {
    "lambda": {
        "namespace": "AWS/Lambda",
        "dimension": "FunctionName",
        "alarms": [
            {"metric": "Errors", "stat": "Sum", "threshold": 1, "op": ">=", "period": 300, "evals": 1},
            {"metric": "Throttles", "stat": "Sum", "threshold": 1, "op": ">=", "period": 300, "evals": 1},
            {
                "metric": "Duration",
                "stat": "p95",
                "threshold": lambda it: int(it.get("timeout_seconds", 3) * 1000 * 0.8),
                "op": ">=",
                "period": 300,
                "evals": 3,
                "datapoints": 2,
                "treat_missing": "notBreaching",
                "why": "p95 duration at 80% of the timeout: timeouts are next",
            },
        ],
    },
    "alb": {
        "namespace": "AWS/ApplicationELB",
        "dimension": "LoadBalancer",
        "alarms": [
            {"metric": "HTTPCode_ELB_5XX_Count", "stat": "Sum", "threshold": 10, "op": ">=", "period": 300, "evals": 1},
            {
                "metric": "HTTPCode_Target_5XX_Count",
                "stat": "Sum",
                "threshold": 10,
                "op": ">=",
                "period": 300,
                "evals": 1,
            },
            {
                "metric": "TargetResponseTime",
                "stat": "p95",
                "threshold": 1.0,
                "op": ">=",
                "period": 300,
                "evals": 3,
                "datapoints": 2,
                "treat_missing": "notBreaching",
            },
        ],
    },
    "apigateway": {
        "namespace": "AWS/ApiGateway",
        "dimension": "ApiName",
        "alarms": [
            {"metric": "5XXError", "stat": "Sum", "threshold": 5, "op": ">=", "period": 300, "evals": 1},
            {
                "metric": "Latency",
                "stat": "p95",
                "threshold": 2000,
                "op": ">=",
                "period": 300,
                "evals": 3,
                "datapoints": 2,
                "treat_missing": "notBreaching",
            },
        ],
    },
    "rds": {
        "namespace": "AWS/RDS",
        "dimension": "DBInstanceIdentifier",
        "alarms": [
            {
                "metric": "CPUUtilization",
                "stat": "Average",
                "threshold": 80,
                "op": ">=",
                "period": 300,
                "evals": 3,
                "treat_missing": "missing",
            },
            {
                "metric": "FreeStorageSpace",
                "stat": "Minimum",
                "threshold": lambda it: int(it.get("free_storage_gb", 10) * GIB),
                "op": "<=",
                "period": 300,
                "evals": 1,
                "treat_missing": "missing",
            },
            {
                "metric": "FreeableMemory",
                "stat": "Minimum",
                "threshold": 256 * 1024**2,
                "op": "<=",
                "period": 300,
                "evals": 3,
                "treat_missing": "missing",
            },
        ],
    },
    "sqs": {
        "namespace": "AWS/SQS",
        "dimension": "QueueName",
        "alarms": [
            {
                "metric": "ApproximateAgeOfOldestMessage",
                "stat": "Maximum",
                "threshold": lambda it: int(it.get("max_age_seconds", 300)),
                "op": ">=",
                "period": 300,
                "evals": 1,
            },
        ],
    },
    "sqs_dlq": {
        "namespace": "AWS/SQS",
        "dimension": "QueueName",
        "alarms": [
            {
                "metric": "ApproximateNumberOfMessagesVisible",
                "stat": "Maximum",
                "threshold": 1,
                "op": ">=",
                "period": 300,
                "evals": 1,
                "why": "any message in a dead-letter queue is a failed job",
            },
        ],
    },
    "ec2": {
        "namespace": "AWS/EC2",
        "dimension": "InstanceId",
        "alarms": [
            {
                "metric": "StatusCheckFailed",
                "stat": "Maximum",
                "threshold": 1,
                "op": ">=",
                "period": 60,
                "evals": 2,
                "treat_missing": "breaching",
            },
            {
                "metric": "CPUUtilization",
                "stat": "Average",
                "threshold": 90,
                "op": ">=",
                "period": 300,
                "evals": 3,
                "treat_missing": "missing",
            },
        ],
    },
    "dynamodb": {
        "namespace": "AWS/DynamoDB",
        "dimension": "TableName",
        "alarms": [
            {"metric": "ReadThrottleEvents", "stat": "Sum", "threshold": 1, "op": ">=", "period": 300, "evals": 1},
            {"metric": "WriteThrottleEvents", "stat": "Sum", "threshold": 1, "op": ">=", "period": 300, "evals": 1},
            {"metric": "SystemErrors", "stat": "Sum", "threshold": 1, "op": ">=", "period": 300, "evals": 1},
        ],
    },
}
OPS = {
    ">=": "GreaterThanOrEqualToThreshold",
    ">": "GreaterThanThreshold",
    "<=": "LessThanOrEqualToThreshold",
    "<": "LessThanThreshold",
}
ERROR_METRICS = re.compile(r"error|5xx|4xx|throttl|fault|failed|deadletter", re.I)


def items_of(inventory: dict, kind: str) -> list[dict]:
    out = []
    for it in inventory.get(kind) or []:
        out.append({"name": it} if isinstance(it, str) else dict(it))
    return [i for i in out if i.get("name")]


def logical_id(*parts: str) -> str:
    return "".join(re.sub(r"[^A-Za-z0-9]", " ", p).title().replace(" ", "") for p in parts)[:255]


def build_alarms(inventory: dict, prefix: str = "") -> list[dict]:
    """Return flat alarm definitions (CloudFormation property names)."""
    alarms = []
    unknown = set(inventory) - set(CATALOG) - {"sns_topic_arn"}
    if unknown:
        raise ValueError(f"unknown inventory keys: {', '.join(sorted(unknown))} (allowed: {', '.join(CATALOG)})")
    for kind, spec in CATALOG.items():
        for it in items_of(inventory, kind):
            for a in spec["alarms"]:
                threshold = a["threshold"](it) if callable(a["threshold"]) else a["threshold"]
                threshold = it.get("thresholds", {}).get(a["metric"], threshold)
                short = it["name"].split("/")[1] if kind == "alb" and it["name"].count("/") >= 2 else it["name"]
                props = {
                    "AlarmName": f"{prefix}{kind}-{short}-{a['metric']}",
                    "AlarmDescription": a.get("why", f"{a['metric']} {a['op']} {threshold} on {it['name']}")
                    + ". Runbook: add a link.",
                    "Namespace": spec["namespace"],
                    "MetricName": a["metric"],
                    "Dimensions": [{"Name": spec["dimension"], "Value": it["name"]}],
                    "Period": a["period"],
                    "EvaluationPeriods": a["evals"],
                    "DatapointsToAlarm": a.get("datapoints", a["evals"]),
                    "Threshold": threshold,
                    "ComparisonOperator": OPS[a["op"]],
                    "TreatMissingData": a.get("treat_missing", "notBreaching"),
                }
                if a["stat"].startswith("p"):
                    props["ExtendedStatistic"] = a["stat"]
                else:
                    props["Statistic"] = a["stat"]
                alarms.append({"id": logical_id(kind, short, a["metric"], "Alarm"), "props": props})
    return alarms


def template(inventory: dict, prefix: str = "") -> dict:
    resources = {}
    for a in build_alarms(inventory, prefix):
        props = dict(a["props"])
        props["AlarmActions"] = [{"Ref": "AlarmTopicArn"}]
        props["OKActions"] = [{"Ref": "AlarmTopicArn"}]
        resources[a["id"]] = {"Type": "AWS::CloudWatch::Alarm", "Properties": props}
    if not resources:
        raise ValueError("inventory lists no resources")
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Baseline CloudWatch alarms generated by cw_alarms.py. Review thresholds before deploying.",
        "Parameters": {
            "AlarmTopicArn": {
                "Type": "String",
                "Description": "SNS topic that receives ALARM and OK notifications",
                **({"Default": inventory["sns_topic_arn"]} if inventory.get("sns_topic_arn") else {}),
            }
        },
        "Resources": resources,
    }


def _yaml_scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if (
        s == ""
        or re.search(r"[:#{}\[\],&*!|>'\"%@`]|^\s|\s$|^[-?]", s)
        or s.lower() in ("yes", "no", "true", "false", "null")
    ):
        return json.dumps(s)
    if re.match(r"^[\d.eE+-]+$", s):
        return json.dumps(s)
    return s


def to_yaml(obj, indent: int = 0) -> str:
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.append(to_yaml(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {_yaml_scalar(v) if not isinstance(v, (dict, list)) else json.dumps(v)}")
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, dict) and v:
                inner = to_yaml(v, indent + 1).splitlines()
                lines.append(f"{pad}- {inner[0].strip()}")
                lines += inner[1:]
            else:
                lines.append(f"{pad}- {_yaml_scalar(v)}")
    return "\n".join(lines)


def audit(alarms_doc: dict, inventory: dict | None = None) -> list[dict]:
    out = []
    metric_alarms = alarms_doc.get("MetricAlarms") or []
    composite = alarms_doc.get("CompositeAlarms") or []

    def add(alarm, check, severity, message, fix):
        out.append({"alarm": alarm, "check": check, "severity": severity, "message": message, "fix": fix})

    for a in metric_alarms + composite:
        name = a.get("AlarmName", "?")
        if not a.get("AlarmActions"):
            add(name, "cw.no_actions", "high", "alarm has no AlarmActions; nobody is notified", "Add an SNS topic ARN")
        elif a.get("ActionsEnabled") is False:
            add(name, "cw.actions_disabled", "medium", "ActionsEnabled is false", "Re-enable actions")
        if a.get("StateValue") == "INSUFFICIENT_DATA":
            add(
                name,
                "cw.insufficient_data",
                "low",
                "state is INSUFFICIENT_DATA: metric missing, wrong dimensions or resource deleted",
                "Check namespace/dimension values against the resource; delete alarms for removed resources",
            )
        if a.get("StateValue") == "ALARM":
            add(name, "cw.in_alarm", "info", f"currently in ALARM since {a.get('StateUpdatedTimestamp', '?')}", "-")
        if not a.get("AlarmDescription"):
            add(name, "cw.no_description", "info", "no description or runbook link", "Say what it means and what to do")
    for a in metric_alarms:
        name = a.get("AlarmName", "?")
        metric = a.get("MetricName") or ""
        evals = a.get("EvaluationPeriods", 1)
        dp = a.get("DatapointsToAlarm", evals)
        period = a.get("Period", 300) or 300
        if metric and ERROR_METRICS.search(metric) and a.get("TreatMissingData", "missing") == "missing":
            add(
                name,
                "cw.treat_missing",
                "low",
                f"{metric} has no data when nothing fails; TreatMissingData 'missing' keeps the alarm in INSUFFICIENT_DATA",
                "Set TreatMissingData to notBreaching",
            )
        if period < 60 and evals == 1 and dp == 1:
            add(
                name,
                "cw.noisy",
                "low",
                f"one {period}s datapoint triggers the alarm (high-resolution, very noisy)",
                "Use 60s+ periods or M out of N datapoints",
            )
        if not a.get("OKActions") and a.get("AlarmActions"):
            add(name, "cw.no_ok_action", "info", "no OKActions; responders never hear it recovered", "Add OKActions")
    if inventory:
        out += coverage(metric_alarms, inventory)
    return out


def coverage(metric_alarms: list[dict], inventory: dict) -> list[dict]:
    have = set()
    for a in metric_alarms:
        metrics = [a] + [(m.get("MetricStat") or {}).get("Metric", {}) for m in a.get("Metrics") or []]
        for m in metrics:
            for d in m.get("Dimensions") or []:
                have.add((m.get("Namespace"), m.get("MetricName"), d.get("Name"), d.get("Value")))
    out = []
    for kind, spec in CATALOG.items():
        for it in items_of(inventory, kind):
            missing = [
                a["metric"]
                for a in spec["alarms"]
                if (spec["namespace"], a["metric"], spec["dimension"], it["name"]) not in have
            ]
            if missing:
                out.append(
                    {
                        "alarm": f"{kind}:{it['name']}",
                        "check": "cw.missing_alarm",
                        "severity": "medium",
                        "message": "no alarm on " + ", ".join(missing),
                        "fix": "Run `cw_alarms.py generate` for the baseline, or add the alarms by hand",
                    }
                )
    return out


def read_json(path: str):
    return json.loads(sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Generate and audit CloudWatch alarms from local JSON. Offline.")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="print a CloudFormation template with baseline alarms")
    g.add_argument("inventory", help="inventory JSON (see references/inventory.md)")
    g.add_argument("--format", choices=["yaml", "json"], default="yaml")
    g.add_argument("--prefix", default="", help="prefix for alarm names, e.g. prod-")
    a = sub.add_parser("audit", help="audit saved `aws cloudwatch describe-alarms` output")
    a.add_argument("alarms", help="describe-alarms JSON, or - for stdin")
    a.add_argument("--inventory", help="inventory JSON to check coverage")
    a.add_argument("--json", action="store_true", help="print JSON")
    a.add_argument("--fail-on", choices=SEVERITIES, default="high")
    args = p.parse_args(argv)
    try:
        if args.cmd == "generate":
            tpl = template(read_json(args.inventory), args.prefix)
            print(json.dumps(tpl, indent=2) if args.format == "json" else to_yaml(tpl))
            return 0
        doc = read_json(args.alarms)
        inv = read_json(args.inventory) if args.inventory else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not isinstance(doc, dict) or not ("MetricAlarms" in doc or "CompositeAlarms" in doc):
        print("error: expected `aws cloudwatch describe-alarms` output (MetricAlarms)", file=sys.stderr)
        return 2
    findings = audit(doc, inv)
    rank = SEVERITIES.index
    findings.sort(key=lambda f: (-rank(f["severity"]), f["alarm"]))
    if args.json:
        print(json.dumps({"alarms": len(doc.get("MetricAlarms") or []), "findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['check']} {f['alarm']}: {f['message']}\n    fix: {f['fix']}")
        print(f"\n{len(doc.get('MetricAlarms') or [])} metric alarms, {len(findings)} findings")
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
