import json

import pytest

from conftest import ROOT, fixture, load_json, load_script, run_script

SKILL = "aws-cloudwatch-alarms"
SCRIPT = "cw_alarms.py"
m = load_script(SKILL, SCRIPT)
EXAMPLE = ROOT / "skills" / SKILL / "assets" / "inventory.example.json"


def test_build_alarms_counts_and_thresholds():
    inv = json.loads(EXAMPLE.read_text())
    alarms = m.build_alarms(inv, "prod-")
    assert len(alarms) == 21
    by_name = {a["props"]["AlarmName"]: a["props"] for a in alarms}
    dur = by_name["prod-lambda-orders-api-Duration"]
    assert dur["Threshold"] == 8000 and dur["ExtendedStatistic"] == "p95" and "Statistic" not in dur
    assert by_name["prod-rds-prod-db-FreeStorageSpace"]["Threshold"] == 20 * 1024**3
    assert by_name["prod-rds-prod-db-FreeStorageSpace"]["ComparisonOperator"] == "LessThanOrEqualToThreshold"
    assert by_name["prod-sqs-orders-ApproximateAgeOfOldestMessage"]["Threshold"] == 600
    assert (
        by_name["prod-alb-web-prod-HTTPCode_ELB_5XX_Count"]["Dimensions"][0]["Value"] == "app/web-prod/50dc6c495c0c9188"
    )
    assert len({a["id"] for a in alarms}) == len(alarms)


def test_threshold_override():
    alarms = m.build_alarms({"lambda": [{"name": "f", "thresholds": {"Errors": 5}}]})
    assert next(a for a in alarms if a["props"]["MetricName"] == "Errors")["props"]["Threshold"] == 5


def test_unknown_inventory_key():
    with pytest.raises(ValueError, match="unknown inventory keys"):
        m.build_alarms(load_json("cloudwatch", "inventory-bad.json"))
    with pytest.raises(ValueError, match="no resources"):
        m.template({})


def test_template_structure():
    tpl = m.template({"lambda": ["f"], "sns_topic_arn": "arn:aws:sns:eu-west-1:111122223333:t"})
    assert tpl["Parameters"]["AlarmTopicArn"]["Default"].endswith(":t")
    res = next(iter(tpl["Resources"].values()))
    assert res["Type"] == "AWS::CloudWatch::Alarm"
    assert res["Properties"]["AlarmActions"] == [{"Ref": "AlarmTopicArn"}]


def test_yaml_output_parses_with_pyyaml():
    yaml = pytest.importorskip("yaml")
    tpl = m.template(json.loads(EXAMPLE.read_text()))
    assert yaml.safe_load(m.to_yaml(tpl)) == json.loads(json.dumps(tpl))


@pytest.mark.parametrize(
    "value,expected",
    [("a: b", '"a: b"'), ("yes", '"yes"'), ("123", '"123"'), ("plain", "plain"), (True, "true"), (5, "5")],
)
def test_yaml_scalar_quoting(value, expected):
    assert m._yaml_scalar(value) == expected


def test_audit_findings():
    doc = load_json("cloudwatch", "describe-alarms.json")
    got = {(f["check"], f["alarm"]) for f in m.audit(doc)}
    assert ("cw.no_actions", "orders-api-throttles") in got
    assert ("cw.actions_disabled", "db-cpu") in got
    assert ("cw.insufficient_data", "old-fn-errors") in got
    assert ("cw.treat_missing", "old-fn-errors") in got
    assert ("cw.noisy", "hires") in got
    assert ("cw.in_alarm", "hires") in got
    assert ("cw.no_ok_action", "hires") in got
    assert ("cw.no_description", "old-fn-errors") in got
    assert not any(a == "orders-api-errors" for _, a in got)


def test_coverage_counts_metric_math():
    doc = load_json("cloudwatch", "describe-alarms.json")
    cov = {f["alarm"]: f["message"] for f in m.coverage(doc["MetricAlarms"], load_json("cloudwatch", "inventory.json"))}
    assert "lambda:orders-api" not in cov  # Errors, Throttles and Duration (metric math) exist
    assert "FreeStorageSpace" in cov["rds:prod-db"] and "CPUUtilization" not in cov["rds:prod-db"]
    assert "sqs_dlq:orders-dlq" in cov


def test_generated_alarms_cover_inventory():
    inv = json.loads(EXAMPLE.read_text())
    alarms = [a["props"] for a in m.build_alarms(inv)]
    for a in alarms:
        a["AlarmActions"] = ["arn"]
        a["OKActions"] = ["arn"]
        a["AlarmDescription"] = "x"
    assert m.audit({"MetricAlarms": alarms}, inv) == []


def test_cli_generate_and_audit(tmp_path):
    r = run_script(SKILL, SCRIPT, "generate", str(EXAMPLE), "--format", "json")
    assert r.returncode == 0 and len(json.loads(r.stdout)["Resources"]) == 21
    r = run_script(SKILL, SCRIPT, "generate", str(EXAMPLE))
    assert r.returncode == 0 and r.stdout.startswith('AWSTemplateFormatVersion: "2010-09-09"')
    alarms = str(fixture("cloudwatch", "describe-alarms.json"))
    r = run_script(
        SKILL, SCRIPT, "audit", alarms, "--inventory", str(fixture("cloudwatch", "inventory.json")), "--json"
    )
    assert r.returncode == 1 and any(f["check"] == "cw.missing_alarm" for f in json.loads(r.stdout)["findings"])
    r = run_script(SKILL, SCRIPT, "audit", alarms, "--fail-on", "critical")
    assert r.returncode == 0
    bad = tmp_path / "x.json"
    bad.write_text("{}")
    assert run_script(SKILL, SCRIPT, "audit", str(bad)).returncode == 2
    assert run_script(SKILL, SCRIPT, "generate", str(fixture("cloudwatch", "inventory-bad.json"))).returncode == 2
    assert run_script(SKILL, SCRIPT, "audit", str(tmp_path / "missing.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
