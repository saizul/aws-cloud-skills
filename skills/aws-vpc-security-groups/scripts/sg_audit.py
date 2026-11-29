#!/usr/bin/env python3
"""Audit security groups (and optionally VPC flow logs) from saved AWS CLI output. Offline.

Inputs:
  SG_FILE             aws ec2 describe-security-groups            {"SecurityGroups": [...]}
  --enis FILE         aws ec2 describe-network-interfaces         finds unused groups
  --vpcs FILE         aws ec2 describe-vpcs                       with --flow-logs:
  --flow-logs FILE    aws ec2 describe-flow-logs                  VPCs without flow logs

It never calls AWS. Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 23: "Telnet", 5900: "VNC"}
DATA_PORTS = {
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "SQL Server",
    1521: "Oracle",
    27017: "MongoDB",
    6379: "Redis",
    11211: "Memcached",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    5601: "Kibana",
    9042: "Cassandra",
    2379: "etcd",
    2375: "Docker API",
    2376: "Docker API",
    5672: "RabbitMQ",
    9092: "Kafka",
    8086: "InfluxDB",
    5984: "CouchDB",
}
WEB_PORTS = {80, 443}
WORLD = {"0.0.0.0/0", "::/0"}


def finding(sg: dict, check: str, severity: str, message: str, fix: str) -> dict:
    return {
        "group_id": sg.get("GroupId", "?"),
        "group_name": sg.get("GroupName", "?"),
        "vpc_id": sg.get("VpcId", ""),
        "check": check,
        "severity": severity,
        "message": message,
        "fix": fix,
    }


def port_range(perm: dict) -> tuple[int, int] | None:
    proto = str(perm.get("IpProtocol", ""))
    if proto in ("-1", "all"):
        return (0, 65535)
    if proto in ("icmp", "icmpv6", "1", "58"):
        return None
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    if lo is None or hi is None or lo == -1:
        return (0, 65535)
    return (int(lo), int(hi))


def describe_ports(rng: tuple[int, int] | None, proto: str) -> str:
    if rng is None:
        return proto
    if proto in ("-1", "all"):
        return "all traffic"
    lo, hi = rng
    return f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}"


def sources(perm: dict) -> list[tuple[str, str]]:
    out = [(r.get("CidrIp", ""), r.get("Description", "")) for r in perm.get("IpRanges") or []]
    out += [(r.get("CidrIpv6", ""), r.get("Description", "")) for r in perm.get("Ipv6Ranges") or []]
    return out


def is_public_wide(cidr: str) -> bool:
    """A public (non-private) range larger than a /24 (IPv4) or /48 (IPv6)."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if net.is_private or str(net) in WORLD:
        return False
    return net.prefixlen < (24 if net.version == 4 else 48)


def check_group(sg: dict, used: set[str] | None) -> list[dict]:
    out = []
    for perm in sg.get("IpPermissions") or []:
        proto = str(perm.get("IpProtocol", ""))
        rng = port_range(perm)
        ports = describe_ports(rng, proto)
        for cidr, desc in sources(perm):
            if cidr in WORLD:
                if rng is None:
                    out.append(finding(sg, "sg.world_icmp", "info", f"{ports} open to {cidr}", "Fine for ping/PMTU"))
                    continue
                lo, hi = rng
                admin = [f"{p} {n}" for p, n in ADMIN_PORTS.items() if lo <= p <= hi]
                data = [f"{p} {n}" for p, n in DATA_PORTS.items() if lo <= p <= hi]
                if proto in ("-1", "all"):
                    out.append(
                        finding(
                            sg,
                            "sg.world_all_traffic",
                            "critical",
                            f"all traffic open to {cidr}",
                            "Remove the rule; allow only the ports the service needs, from known sources",
                        )
                    )
                elif admin:
                    out.append(
                        finding(
                            sg,
                            "sg.world_admin_port",
                            "critical",
                            f"{ports} ({', '.join(admin)}) open to {cidr}",
                            "Use SSM Session Manager or EC2 Instance Connect Endpoint and remove the rule; "
                            "otherwise allow only your office/VPN /32",
                        )
                    )
                elif data and hi - lo < 100:
                    out.append(
                        finding(
                            sg,
                            "sg.world_database_port",
                            "critical",
                            f"{ports} ({', '.join(data)}) open to {cidr}",
                            "Allow the port only from the application security group (UserIdGroupPairs)",
                        )
                    )
                elif hi - lo >= 100:
                    out.append(
                        finding(
                            sg,
                            "sg.world_port_range",
                            "high",
                            f"{ports} ({hi - lo + 1} ports) open to {cidr}"
                            + (f", including {', '.join(data)}" if data else ""),
                            "Narrow to the exact ports in use",
                        )
                    )
                elif lo in WEB_PORTS and hi in WEB_PORTS:
                    out.append(
                        finding(
                            sg,
                            "sg.world_web",
                            "info",
                            f"{ports} open to {cidr}",
                            "Expected on load balancers/CloudFront origins; instances behind an ALB should allow only the ALB group",
                        )
                    )
                else:
                    out.append(
                        finding(
                            sg,
                            "sg.world_other_port",
                            "medium",
                            f"{ports} open to {cidr}",
                            "Confirm the service must be public; otherwise restrict the source",
                        )
                    )
            elif is_public_wide(cidr):
                out.append(
                    finding(
                        sg,
                        "sg.wide_public_cidr",
                        "low",
                        f"{ports} open to the large public range {cidr}",
                        "Use the exact /32 addresses or a managed prefix list",
                    )
                )
            if cidr and not desc and cidr not in WORLD:
                out.append(
                    finding(
                        sg,
                        "sg.no_rule_description",
                        "info",
                        f"rule {ports} from {cidr} has no description",
                        "Describe who/what the source is",
                    )
                )
    if sg.get("GroupName") == "default" and (sg.get("IpPermissions") or sg.get("IpPermissionsEgress")):
        out.append(
            finding(
                sg,
                "sg.default_group_has_rules",
                "low",
                "the VPC default security group has rules (CIS AWS Foundations: restrict all traffic)",
                "Remove all inbound and outbound rules from the default group; use dedicated groups",
            )
        )
    if used is not None and sg.get("GroupId") not in used and sg.get("GroupName") != "default":
        out.append(
            finding(
                sg,
                "sg.unused",
                "low",
                "not attached to any network interface",
                "Delete it after checking it is not referenced by other groups or templates",
            )
        )
    return out


def flow_log_findings(vpcs: dict, flow_logs: dict) -> list[dict]:
    covered = {fl.get("ResourceId") for fl in flow_logs.get("FlowLogs") or [] if fl.get("FlowLogStatus") == "ACTIVE"}
    out = []
    for v in vpcs.get("Vpcs") or []:
        if v.get("VpcId") not in covered:
            out.append(
                {
                    "group_id": "-",
                    "group_name": "-",
                    "vpc_id": v.get("VpcId"),
                    "check": "vpc.no_flow_logs",
                    "severity": "low",
                    "message": "VPC has no active flow logs (no record of accepted/rejected traffic)",
                    "fix": "Enable flow logs to CloudWatch Logs or S3 (REJECT-only is a cheap start)",
                }
            )
    return out


def referenced_groups(groups: list[dict]) -> set[str]:
    refs = set()
    for sg in groups:
        for perm in (sg.get("IpPermissions") or []) + (sg.get("IpPermissionsEgress") or []):
            for pair in perm.get("UserIdGroupPairs") or []:
                refs.add(pair.get("GroupId"))
    return refs


def audit(sg_doc: dict, enis: dict | None = None, vpcs: dict | None = None, flow_logs: dict | None = None):
    groups = sg_doc.get("SecurityGroups") or []
    used = None
    if enis is not None:
        used = {g.get("GroupId") for ni in enis.get("NetworkInterfaces") or [] for g in ni.get("Groups") or []}
        used |= referenced_groups(groups)
    out = [f for sg in groups for f in check_group(sg, used)]
    if vpcs is not None and flow_logs is not None:
        out += flow_log_findings(vpcs, flow_logs)
    return groups, out


def read(path: str | None):
    if path is None:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Audit security groups from `aws ec2 describe-security-groups` output: world-open admin, "
        "database and all-traffic rules, wide ranges, default group, unused groups, VPC flow logs. Offline.",
    )
    p.add_argument("security_groups", help="describe-security-groups JSON")
    p.add_argument("--enis", help="describe-network-interfaces JSON (to find unused groups)")
    p.add_argument("--vpcs", help="describe-vpcs JSON (with --flow-logs)")
    p.add_argument("--flow-logs", help="describe-flow-logs JSON (with --vpcs)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low", help="default hides info")
    args = p.parse_args(argv)
    try:
        doc = read(args.security_groups)
        enis, vpcs, fls = read(args.enis), read(args.vpcs), read(args.flow_logs)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not isinstance(doc, dict) or "SecurityGroups" not in doc:
        print("error: expected `aws ec2 describe-security-groups` output", file=sys.stderr)
        return 2
    groups, findings = audit(doc, enis, vpcs, fls)
    rank = SEVERITIES.index
    shown = [f for f in findings if rank(f["severity"]) >= rank(args.min_severity)]
    shown.sort(key=lambda f: (-rank(f["severity"]), f["group_id"]))
    if args.json:
        print(json.dumps({"groups": len(groups), "findings": shown}, indent=2))
    else:
        for f in shown:
            where = f"{f['group_id']} ({f['group_name']})" if f["group_id"] != "-" else f["vpc_id"]
            print(f"[{f['severity'].upper()}] {f['check']} {where}: {f['message']}\n    fix: {f['fix']}")
        print(f"\n{len(groups)} security groups, {len(shown)} findings")
    return 1 if any(rank(f["severity"]) >= rank(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
