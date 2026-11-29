import json

import pytest

from conftest import fixture, load_json, load_script, run_script

SKILL = "aws-vpc-security-groups"
SCRIPT = "sg_audit.py"
m = load_script(SKILL, SCRIPT)
SGS = load_json("sg", "security-groups.json")


def findings(**kw):
    return m.audit(SGS, **kw)[1]


def pairs(fs):
    return {(f["check"], f["group_id"]) for f in fs}


def test_world_open_rules():
    got = pairs(findings())
    assert ("sg.world_admin_port", "sg-0a1") in got
    assert ("sg.world_database_port", "sg-0b2") in got
    assert ("sg.world_all_traffic", "sg-0c3") in got
    assert ("sg.world_port_range", "sg-0d4") in got
    assert ("sg.world_other_port", "sg-0f6") in got
    assert ("sg.world_web", "sg-0f6") in got
    assert ("sg.world_icmp", "sg-0f6") in got
    assert ("sg.wide_public_cidr", "sg-0d4") in got
    assert ("sg.default_group_has_rules", "sg-0g7") in got


def test_severities():
    sev = {(f["check"], f["group_id"]): f["severity"] for f in findings()}
    assert sev[("sg.world_admin_port", "sg-0a1")] == "critical"
    assert sev[("sg.world_port_range", "sg-0d4")] == "high"
    assert sev[("sg.world_web", "sg-0f6")] == "info"


def test_restricted_ssh_is_fine():
    got = pairs(findings())
    assert not any(g == "sg-0h8" and c.startswith("sg.world") for c, g in got)
    assert ("sg.no_rule_description", "sg-0h8") not in got  # has a description
    assert ("sg.no_rule_description", "sg-0d4") in got


def test_unused_groups_with_enis():
    unused = {f["group_id"] for f in findings(enis=load_json("sg", "enis.json")) if f["check"] == "sg.unused"}
    # sg-0d4 is attached; sg-0g7 is default; sg-0b2 is not referenced by others
    assert unused == {"sg-0b2", "sg-0c3", "sg-0h8"}
    assert not any(f["check"] == "sg.unused" for f in findings())


def test_referenced_group_is_not_unused():
    doc = {
        "SecurityGroups": [
            {
                "GroupId": "sg-a",
                "GroupName": "a",
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1, "UserIdGroupPairs": [{"GroupId": "sg-b"}]}
                ],
            },
            {"GroupId": "sg-b", "GroupName": "b", "IpPermissions": []},
        ]
    }
    unused = {f["group_id"] for f in m.audit(doc, enis={"NetworkInterfaces": []})[1] if f["check"] == "sg.unused"}
    assert unused == {"sg-a"}


def test_flow_logs():
    fs = findings(vpcs=load_json("sg", "vpcs.json"), flow_logs=load_json("sg", "flow-logs.json"))
    assert [f["vpc_id"] for f in fs if f["check"] == "vpc.no_flow_logs"] == ["vpc-0e5"]


@pytest.mark.parametrize(
    "perm,expected",
    [
        ({"IpProtocol": "-1"}, (0, 65535)),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}, (22, 22)),
        ({"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1}, None),
        ({"IpProtocol": "6"}, (0, 65535)),
    ],
)
def test_port_range(perm, expected):
    assert m.port_range(perm) == expected


@pytest.mark.parametrize(
    "cidr,expected",
    [
        ("198.51.0.0/16", True),
        ("203.0.113.0/24", False),
        ("10.0.0.0/8", False),
        ("0.0.0.0/0", False),
        ("2001:db8::/32", False),
        ("bad", False),
    ],
)
def test_is_public_wide(cidr, expected):
    assert m.is_public_wide(cidr) is expected


def test_cli():
    f = str(fixture("sg", "security-groups.json"))
    r = run_script(SKILL, SCRIPT, f)
    assert r.returncode == 1 and "sg.world_admin_port" in r.stdout and "[INFO]" not in r.stdout
    r = run_script(SKILL, SCRIPT, f, "--json", "--min-severity", "info", "--enis", str(fixture("sg", "enis.json")))
    data = json.loads(r.stdout)
    assert data["groups"] == 7 and any(x["check"] == "sg.unused" for x in data["findings"])
    r = run_script(
        SKILL, SCRIPT, f, "--vpcs", str(fixture("sg", "vpcs.json")), "--flow-logs", str(fixture("sg", "flow-logs.json"))
    )
    assert "vpc.no_flow_logs vpc-0e5" in r.stdout


def test_cli_clean_and_errors(tmp_path):
    clean = tmp_path / "sg.json"
    clean.write_text(json.dumps({"SecurityGroups": [SGS["SecurityGroups"][-1]]}))
    assert run_script(SKILL, SCRIPT, str(clean)).returncode == 0
    (tmp_path / "x.json").write_text("{}")
    assert run_script(SKILL, SCRIPT, str(tmp_path / "x.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, str(tmp_path / "missing.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
