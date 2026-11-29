import json

import pytest

from conftest import fixture, load_script, run_script

SKILL = "aws-cost-reduction"
SCRIPT = "cost_report.py"
m = load_script(SKILL, SCRIPT)


def parse(name, **kw):
    return m.parse_csv(fixture("cost", name).read_text(), **kw)


def test_wide_console_export():
    label, data = parse("costs-by-service.csv")
    assert label == "Service"
    assert sorted(data) == ["2026-08", "2026-09", "2026-10"]
    assert data["2026-10"]["EC2-Other"] == 900.0
    assert "Tax" not in data["2026-10"] and "Total costs" not in data["2026-10"]


def test_wide_daily():
    _, data = parse("costs-by-service.csv", monthly=False)
    assert "2026-10-01" in data


def test_long_format_amount_parsing():
    label, data = parse("costs-long.csv")
    assert label == "service"
    assert data["2026-10"]["Amazon Elastic Compute Cloud - Compute"] == pytest.approx(1291.5)
    assert data["2026-10"]["Amazon DynamoDB"] == pytest.approx(88.2)
    assert data["2026-11"]["Amazon DynamoDB"] == pytest.approx(-5.0)
    assert "Refund" not in data["2026-11"]


def test_cur_columns():
    label, data = parse("cur-extract.csv")
    assert label == "lineItem/UsageType"
    assert list(data) == ["2026-10"]
    assert data["2026-10"]["EU-NatGateway-Bytes"] == pytest.approx(180.25)


def test_unrecognised_and_empty():
    with pytest.raises(ValueError):
        parse("not-costs.csv")
    with pytest.raises(ValueError):
        m.parse_csv("header\n")


@pytest.mark.parametrize(
    "value,expected",
    [("1,234.50", 1234.5), ("$12", 12.0), ("(3.00)", -3.0), ("", None), ("-", None), ("abc", None)],
)
def test_parse_amount(value, expected):
    assert m.parse_amount(value) == expected


@pytest.mark.parametrize(
    "value,monthly,expected",
    [
        ("2026-10-05", True, "2026-10"),
        ("2026-10-05", False, "2026-10-05"),
        ("10/5/2026", True, "2026-10"),
        ("Q4", True, "Q4"),
    ],
)
def test_norm_period(value, monthly, expected):
    assert m.norm_period(value, monthly) == expected


def test_analyse_top_changes_and_hints():
    rep = m.analyse(*parse("costs-by-service.csv"))
    assert rep["top"][0]["group"] == "EC2-Instances"
    assert rep["concentration"] == ["EC2-Instances"]
    assert rep["changes"][0]["group"] == "EC2-Other" and rep["changes"][0]["delta"] == pytest.approx(379.5)
    assert rep["last_period_change_pct"] == pytest.approx(19.1)
    assert any("Savings Plan" in h for h in rep["top"][0]["hints"])


def test_new_group_has_no_pct():
    data = {"2026-01": {"a": 100.0}, "2026-02": {"a": 100.0, "b": 80.0}}
    rep = m.analyse("Service", data, min_change=50)
    assert rep["changes"] == [{"group": "b", "previous": 0.0, "current": 80.0, "delta": 80.0, "pct": None}]
    assert "new" in m.render(rep)


@pytest.mark.parametrize(
    "name,needle",
    [
        ("EU-NatGateway-Bytes", "gateway endpoints"),
        ("EU-EBS:VolumeUsage.gp2", "gp3"),
        ("Amazon CloudWatch", "retention"),
        ("EU-PublicIPv4:IdleAddress", "Elastic IPs"),
        ("AWS Lambda", "arm64"),
        ("Amazon Simple Storage Service", "lifecycle"),
    ],
)
def test_hints(name, needle):
    assert any(needle in h for h in m.hints_for(name))


def test_cli():
    r = run_script(SKILL, SCRIPT, str(fixture("cost", "costs-by-service.csv")))
    assert r.returncode == 0 and "Top cost drivers" in r.stdout and "Where to look first" in r.stdout
    r = run_script(SKILL, SCRIPT, str(fixture("cost", "costs-by-service.csv")), "--fail-on-increase", "10")
    assert r.returncode == 1
    r = run_script(SKILL, SCRIPT, str(fixture("cost", "costs-by-service.csv")), "--fail-on-increase", "50")
    assert r.returncode == 0
    r = run_script(SKILL, SCRIPT, "-", "--json", "--top", "2", stdin=fixture("cost", "cur-extract.csv").read_text())
    data = json.loads(r.stdout)
    assert r.returncode == 0 and len(data["top"]) == 2


def test_cli_errors(tmp_path):
    assert run_script(SKILL, SCRIPT, str(fixture("cost", "not-costs.csv"))).returncode == 2
    assert run_script(SKILL, SCRIPT, str(tmp_path / "missing.csv")).returncode == 2
    empty = tmp_path / "e.csv"
    empty.write_text("service,cost\nTax,5\n")
    assert run_script(SKILL, SCRIPT, str(empty)).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
