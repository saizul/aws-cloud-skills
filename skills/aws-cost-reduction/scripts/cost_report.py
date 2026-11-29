#!/usr/bin/env python3
"""Summarise an AWS Cost Explorer CSV export and point at the biggest savings. Offline.

Understands three CSV shapes:
  * Cost Explorer console "Download CSV" (wide): first column is the grouping
    (Service, Usage type, Region, ...), one column per group ending in "($)",
    a "<Group> total" row and one row per day or month.
  * Long tables: one row per period and group, with columns such as
    date/period/start, service/usage type/region and cost/amount/unblended cost.
  * Cost and Usage Report (CUR) style columns: lineItem/UsageStartDate,
    lineItem/ProductCode, lineItem/UsageType, lineItem/UnblendedCost.

It never calls AWS. Exit codes: 0 = ok, 1 = --fail-on-increase threshold exceeded,
2 = error (unreadable or unrecognised CSV).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

COST_COLUMNS = [
    "lineitem/unblendedcost",
    "lineitem/netunblendedcost",
    "unblendedcost",
    "unblended cost",
    "netunblendedcost",
    "blendedcost",
    "amortizedcost",
    "cost",
    "amount",
    "total cost",
    "costs",
]
KEY_COLUMNS = [
    "lineitem/usagetype",
    "lineitem/productcode",
    "product/productname",
    "service",
    "usage type",
    "usagetype",
    "region",
    "linked account",
    "account",
    "group",
]
DATE_COLUMNS = ["lineitem/usagestartdate", "bill/billingperiodstartdate", "date", "period", "start", "time period"]
SKIP_KEYS = re.compile(r"^(tax|refund|credit|total costs?)$", re.I)

# (pattern on group name, hint). Patterns are case-insensitive substrings or regexes.
HINTS = [
    (
        r"ec2-other",
        "EC2-Other is mostly EBS volumes, snapshots, NAT Gateway and data transfer: group it by Usage type "
        "to see which one grew",
    ),
    (
        r"ebs|snapshot|volumeusage",
        "EBS: delete unattached volumes, expire old snapshots, move gp2 to gp3 (about 20% cheaper)",
    ),
    (
        r"nat ?gateway|natgateway",
        "NAT Gateway charges per GB processed: add free S3/DynamoDB gateway endpoints, keep traffic in one AZ, "
        "check what pulls images or packages through NAT",
    ),
    (
        r"ec2-instances|elastic compute cloud|boxusage",
        "EC2 compute: rightsize with Compute Optimizer, move to Graviton (arm64), stop non-production at night, "
        "cover the steady baseline with a Compute Savings Plan",
    ),
    (
        r"relational database|rds|aurora",
        "RDS: stop or downsize dev databases, gp3 storage, Reserved Instances for 24/7 databases, "
        "check Aurora I/O-Optimized when I/O is over 25% of the Aurora bill",
    ),
    (
        r"cloudwatch|logs|amazoncloudwatch",
        "CloudWatch: set log group retention (default is never expire), drop debug logs, "
        "use Infrequent Access log class, remove unused custom metrics and dashboards",
    ),
    (
        r"simple storage service|\bs3\b|amazons3|timedstorage",
        "S3: lifecycle rules to Intelligent-Tiering or Glacier, abort incomplete multipart uploads, "
        "expire noncurrent versions, check request costs from chatty jobs",
    ),
    (
        r"data ?transfer|datatransfer|-out-bytes",
        "Data transfer: serve downloads through CloudFront, keep chatty services in the same AZ, "
        "use VPC endpoints instead of public endpoints",
    ),
    (
        r"elastic load balancing|loadbalancer|lcuusage",
        "Load balancers: delete idle ALBs/NLBs (each costs a fixed hourly fee), consolidate with host-based rules",
    ),
    (
        r"virtual private cloud|\bvpc\b|publicipv4|idleaddress",
        "VPC: public IPv4 addresses are billed hourly; release unused Elastic IPs and avoid public IPs on private workloads",
    ),
    (r"lambda", "Lambda: switch to arm64, tune memory with Lambda Power Tuning, cut idle provisioned concurrency"),
    (
        r"dynamodb",
        "DynamoDB: compare on-demand vs provisioned with auto scaling, Standard-IA table class for cold tables, TTL",
    ),
    (r"elasticache", "ElastiCache: rightsize nodes, Graviton node types, reserved nodes for steady clusters"),
    (r"opensearch|elasticsearch", "OpenSearch: rightsize, UltraWarm/cold storage for old indices, Graviton instances"),
    (r"key management|kms", "KMS: enable S3 Bucket Keys, delete unused customer managed keys ($1/month each)"),
    (r"secrets manager", "Secrets Manager: remove unused secrets; non-rotating config can live in SSM Parameter Store"),
    (
        r"\bconfig\b|awsconfig",
        "AWS Config: record only the resource types you need, use periodic recording for noisy types",
    ),
    (
        r"guardduty|security hub|inspector",
        "Security services: review per-feature usage, but do not disable them to save money",
    ),
    (
        r"elastic container|ecs|fargate|eks",
        "Containers: Fargate Spot for tolerant tasks, Graviton, rightsize task CPU/memory",
    ),
    (r"route 53|route53", "Route 53: delete unused hosted zones and health checks"),
]


def parse_amount(value: str) -> float | None:
    v = (value or "").strip().replace(",", "").replace("$", "")
    if v in ("", "-"):
        return None
    if v.startswith("(") and v.endswith(")"):
        v = "-" + v[1:-1]
    try:
        return float(v)
    except ValueError:
        return None


def norm_period(value: str, monthly: bool) -> str:
    v = (value or "").strip()
    m = re.match(r"^(\d{4})-(\d{2})(?:-(\d{2}))?", v)
    if not m:
        m2 = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})", v)  # US style 10/01/2026
        if not m2:
            return v
        y, mo, d = m2.group(3), m2.group(1).zfill(2), m2.group(2).zfill(2)
    else:
        y, mo, d = m.group(1), m.group(2), m.group(3) or "01"
    return f"{y}-{mo}" if monthly else f"{y}-{mo}-{d}"


def find_col(headers: list[str], names: list[str]) -> int | None:
    low = [h.strip().lower() for h in headers]
    for n in names:
        if n in low:
            return low.index(n)
    return None


def parse_csv(text: str, monthly: bool = True) -> tuple[str, dict[str, dict[str, float]]]:
    """Return (group label, {period: {group: cost}})."""
    rows = [r for r in csv.reader(io.StringIO(text.lstrip("﻿"))) if any(c.strip() for c in r)]
    if len(rows) < 2:
        raise ValueError("CSV has no data rows")
    headers = rows[0]
    data: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    # Wide console export.
    if sum(1 for h in headers[1:] if h.strip().endswith("($)")) >= 1:
        label = headers[0].strip() or "Group"
        groups = [re.sub(r"\(\$\)$", "", h.strip()).strip() for h in headers]
        for r in rows[1:]:
            first = r[0].strip()
            if first.lower().endswith("total"):
                continue
            period = norm_period(first, monthly)
            for i in range(1, min(len(r), len(groups))):
                if SKIP_KEYS.match(groups[i]):
                    continue
                amt = parse_amount(r[i])
                if amt is not None:
                    data[period][groups[i]] += amt
        return label, data
    cost_i = find_col(headers, COST_COLUMNS)
    key_i = find_col(headers, KEY_COLUMNS)
    if cost_i is None or key_i is None:
        raise ValueError(
            "unrecognised CSV: need a cost column (cost, amount, unblended cost, lineItem/UnblendedCost) "
            "and a group column (service, usage type, region, lineItem/ProductCode)"
        )
    date_i = find_col(headers, DATE_COLUMNS)
    label = headers[key_i].strip()
    for r in rows[1:]:
        if len(r) <= max(cost_i, key_i):
            continue
        key = r[key_i].strip() or "(blank)"
        if SKIP_KEYS.match(key):
            continue
        amt = parse_amount(r[cost_i])
        if amt is None:
            continue
        period = norm_period(r[date_i], monthly) if date_i is not None and date_i < len(r) else "all"
        data[period][key] += amt
    return label, data


def hints_for(name: str) -> list[str]:
    return [h for pat, h in HINTS if re.search(pat, name, re.I)]


def analyse(label: str, data: dict, top: int = 10, min_change: float = 50.0) -> dict:
    periods = sorted(data)
    totals_by_group: dict[str, float] = defaultdict(float)
    for p in periods:
        for g, v in data[p].items():
            totals_by_group[g] += v
    grand = sum(totals_by_group.values())
    ranked = sorted(totals_by_group.items(), key=lambda kv: -kv[1])
    top_groups = []
    for g, v in ranked[:top]:
        top_groups.append(
            {
                "group": g,
                "cost": round(v, 2),
                "share": round(100 * v / grand, 1) if grand else 0.0,
                "hints": hints_for(g),
            }
        )
    changes = []
    last_change_pct = None
    if len(periods) >= 2:
        prev, cur = periods[-2], periods[-1]
        pt, ct = sum(data[prev].values()), sum(data[cur].values())
        last_change_pct = round(100 * (ct - pt) / pt, 1) if pt else None
        for g in set(data[prev]) | set(data[cur]):
            a, b = data[prev].get(g, 0.0), data[cur].get(g, 0.0)
            if abs(b - a) >= min_change:
                changes.append(
                    {
                        "group": g,
                        "previous": round(a, 2),
                        "current": round(b, 2),
                        "delta": round(b - a, 2),
                        "pct": round(100 * (b - a) / a, 1) if a else None,
                    }
                )
        changes.sort(key=lambda c: -abs(c["delta"]))
    return {
        "group_by": label,
        "periods": [{"period": p, "total": round(sum(data[p].values()), 2)} for p in periods],
        "total": round(grand, 2),
        "top": top_groups,
        "changes": changes,
        "last_period_change_pct": last_change_pct,
        "concentration": [t["group"] for t in top_groups if t["share"] >= 30],
    }


def render(rep: dict) -> str:
    lines = [f"Total {rep['total']:,.2f} USD over {len(rep['periods'])} period(s), grouped by {rep['group_by']}"]
    if len(rep["periods"]) > 1:
        lines.append("Per period: " + ", ".join(f"{p['period']} {p['total']:,.2f}" for p in rep["periods"]))
    if rep["last_period_change_pct"] is not None:
        lines.append(f"Last period vs previous: {rep['last_period_change_pct']:+.1f}%")
    lines.append("")
    lines.append("Top cost drivers")
    for t in rep["top"]:
        lines.append(f"  {t['cost']:>12,.2f}  {t['share']:5.1f}%  {t['group']}")
    if rep["changes"]:
        lines.append("")
        lines.append("Biggest changes (last period vs previous)")
        for c in rep["changes"][:10]:
            pct = f"{c['pct']:+.0f}%" if c["pct"] is not None else "new"
            lines.append(f"  {c['delta']:>+12,.2f}  {pct:>6}  {c['group']}")
    seen = set()
    hint_lines = []
    for t in rep["top"]:
        for h in t["hints"]:
            if h not in seen:
                seen.add(h)
                hint_lines.append(f"  - [{t['group']}] {h}")
    if hint_lines:
        lines.append("")
        lines.append("Where to look first")
        lines += hint_lines
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Summarise a Cost Explorer / CUR CSV: top cost drivers, period-over-period changes, savings hints.",
        epilog="Export from Cost Explorer > Group by Service (or Usage type), Monthly > Download as CSV.",
    )
    p.add_argument("csv", help="CSV file, or - for stdin")
    p.add_argument("--top", type=int, default=10, help="number of groups to show (default 10)")
    p.add_argument("--daily", action="store_true", help="keep daily periods instead of rolling up to months")
    p.add_argument("--min-change", type=float, default=50.0, help="report changes of at least this many USD")
    p.add_argument(
        "--fail-on-increase", type=float, metavar="PCT", help="exit 1 if the last period grew more than PCT percent"
    )
    p.add_argument("--json", action="store_true", help="print JSON")
    args = p.parse_args(argv)
    try:
        text = sys.stdin.read() if args.csv == "-" else Path(args.csv).read_text(encoding="utf-8-sig")
        label, data = parse_csv(text, monthly=not args.daily)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not data:
        print("error: no cost rows found", file=sys.stderr)
        return 2
    rep = analyse(label, data, top=args.top, min_change=args.min_change)
    print(json.dumps(rep, indent=2) if args.json else render(rep))
    if args.fail_on_increase is not None and rep["last_period_change_pct"] is not None:
        if rep["last_period_change_pct"] > args.fail_on_increase:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
