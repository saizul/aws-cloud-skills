#!/usr/bin/env python3
"""Check an AWS Backup plan against RPO, retention and copy requirements. Offline.

Inputs:
  PLAN               aws backup get-backup-plan --backup-plan-id ID   (or the JSON you pass to
                     create-backup-plan: {"BackupPlan": {...}} or {"BackupPlanName": ..., "Rules": [...]})
  --selections FILE  aws backup get-backup-selection ... or list-backup-selections output
  --vaults FILE      aws backup list-backup-vaults (Locked / vault lock status)

Schedule expressions are evaluated by simulating cron(...) over 10 weeks, so the reported
RPO is the longest gap between two scheduled backups (plus the start window).
It never calls AWS. Exit codes: 0 = meets the targets, 1 = findings at or above --fail-on, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
DOW = {"SUN": 1, "MON": 2, "TUE": 3, "WED": 4, "THU": 5, "FRI": 6, "SAT": 7}
MONTHS = {
    m: i + 1 for i, m in enumerate(("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"))
}
COLD_MIN_DAYS = 90


def parse_field(field: str, lo: int, hi: int, names: dict | None = None) -> set[int] | None:
    """Return the set of allowed values, or None for any (* or ?)."""
    field = field.strip().upper()
    if field in ("*", "?"):
        return None
    out: set[int] = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step_s = part.split("/", 1)
            step = int(step_s)
        if part in ("*", ""):
            a, b = lo, hi
        elif "-" in part:
            a_s, b_s = part.split("-", 1)
            a, b = _val(a_s, names), _val(b_s, names)
        else:
            a = _val(part, names)
            b = hi if "/" in field and step > 1 else a
        out.update(range(a, b + 1, step))
    return out


def _val(s: str, names: dict | None) -> int:
    s = s.strip().upper()
    if names and s in names:
        return names[s]
    if not s.isdigit():
        raise ValueError(f"unsupported cron value {s!r}")
    return int(s)


def schedule_times(expr: str, weeks: int = 10) -> list[datetime]:
    expr = expr.strip()
    m = re.match(r"^rate\((\d+)\s+(minute|minutes|hour|hours|day|days)\)$", expr)
    start = datetime(2026, 7, 1)  # July+August: a 31-day month gap is visible
    if m:
        n, unit = int(m.group(1)), m.group(2)
        step = (
            timedelta(minutes=n)
            if unit.startswith("minute")
            else timedelta(hours=n)
            if unit.startswith("hour")
            else timedelta(days=n)
        )
        times, t = [], start
        while t < start + timedelta(weeks=weeks):
            times.append(t)
            t += step
        return times
    m = re.match(r"^cron\((.+)\)$", expr)
    if not m:
        raise ValueError(f"unsupported schedule expression {expr!r}")
    parts = m.group(1).split()
    if len(parts) != 6:
        raise ValueError(f"cron needs 6 fields (minutes hours day-of-month month day-of-week year): {expr!r}")
    minutes = parse_field(parts[0], 0, 59) or set(range(60))
    hours = parse_field(parts[1], 0, 23) or set(range(24))
    dom = parse_field(parts[2], 1, 31)
    months = parse_field(parts[3], 1, 12, MONTHS)
    dow = parse_field(parts[4], 1, 7, DOW)
    times = []
    day = start
    end = start + timedelta(weeks=weeks)
    while day < end:
        aws_dow = (day.weekday() + 1) % 7 + 1  # Monday=2 ... Sunday=1
        ok = (dom is None or day.day in dom) and (dow is None or aws_dow in dow)
        ok = ok and (months is None or day.month in months)
        if ok:
            for h in sorted(hours):
                for mi in sorted(minutes):
                    times.append(day.replace(hour=h, minute=mi))
        day += timedelta(days=1)
    return times


def max_gap_hours(expr: str) -> float | None:
    m = re.match(r"^cron\((.+)\)$", expr.strip())
    if m and len(m.group(1).split()) == 6:
        dom, dow = m.group(1).split()[2], m.group(1).split()[4]
        if re.search(r"[LW#]", dom + dow):
            return 31 * 24.0  # last day / nth weekday: roughly monthly
    times = schedule_times(expr)
    if len(times) < 2:
        return None
    gaps = [(b - a).total_seconds() / 3600 for a, b in zip(times, times[1:])]
    return max(gaps)


def region_account(arn: str) -> tuple[str, str]:
    parts = arn.split(":")
    return (parts[3], parts[4]) if len(parts) > 5 else ("?", "?")


def plan_of(data: dict) -> dict:
    if "BackupPlan" in data and isinstance(data["BackupPlan"], dict):
        return data["BackupPlan"]
    return data


def check(
    data: dict,
    rpo_hours: float | None = None,
    retention_days: int | None = None,
    require_copy: bool = False,
    selections: dict | None = None,
    vaults: dict | None = None,
    plan_region: str | None = None,
) -> list[dict]:
    plan = plan_of(data)
    rules = plan.get("Rules") or []
    out = []

    def add(rule, check_id, severity, message, fix):
        out.append({"rule": rule, "check": check_id, "severity": severity, "message": message, "fix": fix})

    if not rules:
        add("-", "backup.no_rules", "critical", "plan has no rules", "Add at least one rule")
        return out
    best_rpo = None
    longest = 0
    copies = []
    for r in rules:
        name = r.get("RuleName", "?")
        expr = r.get("ScheduleExpression")
        start_window = (r.get("StartWindowMinutes") or 480) / 60
        if r.get("EnableContinuousBackup"):
            best_rpo = 0.1 if best_rpo is None else min(best_rpo, 0.1)
            add(name, "backup.continuous", "info", "continuous backup (PITR) for RDS, Aurora, S3 and SAP HANA", "-")
        if expr:
            try:
                gap = max_gap_hours(expr)
            except ValueError as exc:
                add(
                    name,
                    "backup.bad_schedule",
                    "high",
                    str(exc),
                    "Use cron(Minutes Hours Day-of-month Month Day-of-week Year)",
                )
                gap = None
            if gap is not None:
                rpo = gap + start_window
                best_rpo = rpo if best_rpo is None else min(best_rpo, rpo)
                add(
                    name,
                    "backup.schedule",
                    "info",
                    f"{expr}: longest gap {gap:g} h, worst-case RPO about {rpo:g} h",
                    "-",
                )
        if (r.get("StartWindowMinutes") or 480) < 60:
            add(name, "backup.start_window", "medium", "StartWindowMinutes below 60 (AWS minimum)", "Use 60 or more")
        lc = r.get("Lifecycle") or {}
        delete = lc.get("DeleteAfterDays")
        cold = lc.get("MoveToColdStorageAfterDays")
        if delete is None:
            add(
                name,
                "backup.keep_forever",
                "low",
                "recovery points never expire (storage cost grows forever)",
                "Set DeleteAfterDays",
            )
        else:
            longest = max(longest, int(delete))
        if cold is not None and delete is not None and int(delete) - int(cold) < COLD_MIN_DAYS:
            add(
                name,
                "backup.cold_too_short",
                "high",
                f"cold storage after {cold} d but delete after {delete} d: cold storage needs {COLD_MIN_DAYS}+ days",
                f"Set DeleteAfterDays to at least MoveToColdStorageAfterDays + {COLD_MIN_DAYS}",
            )
        if r.get("TargetBackupVaultName") == "Default":
            add(
                name,
                "backup.default_vault",
                "low",
                "backups go to the Default vault",
                "Use a dedicated vault with its own KMS key and access policy (and Vault Lock)",
            )
        for c in r.get("CopyActions") or []:
            dest = c.get("DestinationBackupVaultArn", "")
            copies.append((name, dest))
            reg, acct = region_account(dest)
            c_delete = (c.get("Lifecycle") or {}).get("DeleteAfterDays")
            add(
                name,
                "backup.copy",
                "info",
                f"copies to region {reg}, account {acct}, kept " + (f"{c_delete} d" if c_delete else "forever"),
                "-",
            )
            if plan_region and reg == plan_region and "?" not in acct:
                add(
                    name,
                    "backup.copy_same_region",
                    "low",
                    "copy stays in the same region",
                    "Copy to a second region for DR",
                )
    if rpo_hours is not None and best_rpo is not None and best_rpo > rpo_hours:
        add(
            "-",
            "backup.rpo_missed",
            "high",
            f"best worst-case RPO {best_rpo:g} h exceeds target {rpo_hours:g} h",
            "Schedule more often or enable continuous backup",
        )
    if rpo_hours is not None and best_rpo is None:
        add("-", "backup.no_schedule", "high", "no rule has a schedule or continuous backup", "Add ScheduleExpression")
    if retention_days is not None and longest and longest < retention_days:
        add(
            "-",
            "backup.retention_short",
            "high",
            f"longest retention {longest} d is below the required {retention_days} d",
            "Raise DeleteAfterDays or add a monthly rule",
        )
    if not copies:
        add(
            "-",
            "backup.no_copy",
            "high" if require_copy else "medium",
            "no copy to another region or account: a region outage or a compromised account loses every backup",
            "Add a CopyActions entry to a vault in another region (and ideally a separate backup account)",
        )
    if selections is not None:
        sel_list = []
        if "BackupSelection" in selections:
            sel_list = [selections["BackupSelection"]]
        elif "BackupSelectionsList" in selections:
            sel_list = selections["BackupSelectionsList"]
        has_targets = any(s.get("Resources") or s.get("ListOfTags") or s.get("Conditions") for s in sel_list)
        if "BackupSelectionsList" in selections and sel_list:
            has_targets = True  # list output has no resource detail
        if not has_targets:
            add(
                "-",
                "backup.no_selection",
                "critical",
                "no resources are assigned to the plan",
                "Add a backup selection (tags or ARNs)",
            )
        for s in sel_list:
            if s.get("Resources") == ["*"] and not s.get("Conditions"):
                add(
                    "-",
                    "backup.select_all",
                    "info",
                    f"selection {s.get('SelectionName')} covers all supported resources",
                    "Confirm cost",
                )
    if vaults is not None:
        targets = {r.get("TargetBackupVaultName") for r in rules}
        for v in vaults.get("BackupVaultList") or []:
            if v.get("BackupVaultName") in targets and not v.get("Locked"):
                add(
                    "-",
                    "backup.vault_unlocked",
                    "medium",
                    f"vault {v['BackupVaultName']} has no Vault Lock: an attacker with admin rights can delete backups",
                    "Enable AWS Backup Vault Lock (governance mode first, compliance once tested)",
                )
    return out


def read(path: str | None):
    if path is None:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Check an AWS Backup plan (get-backup-plan JSON) against RPO, retention and copy targets. Offline.",
    )
    p.add_argument("plan", help="backup plan JSON")
    p.add_argument("--rpo-hours", type=float, help="maximum acceptable data loss in hours")
    p.add_argument("--retention-days", type=int, help="required retention in days (e.g. 35, 365, 2555)")
    p.add_argument("--require-copy", action="store_true", help="treat a missing cross-region/account copy as high")
    p.add_argument("--region", help="region of the plan, to flag same-region copies")
    p.add_argument("--selections", help="get-backup-selection or list-backup-selections JSON")
    p.add_argument("--vaults", help="list-backup-vaults JSON")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high")
    args = p.parse_args(argv)
    try:
        data = read(args.plan)
        findings = check(
            data,
            args.rpo_hours,
            args.retention_days,
            args.require_copy,
            read(args.selections),
            read(args.vaults),
            args.region,
        )
    except (OSError, ValueError, AttributeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rank = SEVERITIES.index
    findings.sort(key=lambda f: -rank(f["severity"]))
    name = plan_of(data).get("BackupPlanName", "?")
    if args.json:
        print(json.dumps({"plan": name, "findings": findings}, indent=2))
    else:
        print(f"Backup plan {name}")
        for f in findings:
            fix = f"\n    fix: {f['fix']}" if f["fix"] != "-" else ""
            print(f"[{f['severity'].upper()}] {f['check']} {f['rule']}: {f['message']}{fix}")
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
