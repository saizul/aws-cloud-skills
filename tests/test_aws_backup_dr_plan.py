import json

import pytest

from conftest import fixture, load_json, load_script, run_script

SKILL = "aws-backup-dr-plan"
SCRIPT = "backup_plan_check.py"
m = load_script(SKILL, SCRIPT)


def ids(findings):
    return {f["check"] for f in findings}


@pytest.mark.parametrize(
    "expr,hours",
    [
        ("cron(0 5 ? * * *)", 24),
        ("cron(0 */6 ? * * *)", 6),
        ("cron(0 1,13 ? * * *)", 12),
        ("cron(0 5 ? * MON-FRI *)", 72),
        ("cron(0 5 ? * SUN *)", 168),
        ("cron(0 5 ? * 1 *)", 168),
        ("cron(0 5 1 * ? *)", 744),
        ("cron(0 5 L * ? *)", 744),
        ("cron(30 * ? * * *)", 1),
        ("rate(12 hours)", 12),
        ("rate(1 day)", 24),
    ],
)
def test_max_gap(expr, hours):
    assert m.max_gap_hours(expr) == hours


@pytest.mark.parametrize("expr", ["cron(0 5 * *)", "daily", "cron(0 5 ? * FUNDAY *)"])
def test_bad_expressions(expr):
    with pytest.raises(ValueError):
        m.max_gap_hours(expr)


def test_weak_plan():
    f = m.check(load_json("backup", "plan-weak.json"), 24, 35, True, None, load_json("backup", "vaults.json"))
    got = ids(f)
    assert {
        "backup.cold_too_short",
        "backup.rpo_missed",
        "backup.no_copy",
        "backup.vault_unlocked",
        "backup.default_vault",
    } <= got
    assert next(x for x in f if x["check"] == "backup.no_copy")["severity"] == "high"


def test_no_copy_is_medium_without_require():
    f = m.check(load_json("backup", "plan-weak.json"))
    assert next(x for x in f if x["check"] == "backup.no_copy")["severity"] == "medium"


def test_good_plan_meets_targets():
    f = m.check(
        load_json("backup", "plan-good.json"),
        rpo_hours=1,
        retention_days=365,
        require_copy=True,
        selections=load_json("backup", "selection-all.json"),
        plan_region="eu-west-1",
    )
    assert {x["severity"] for x in f} <= {"info"}
    assert "backup.continuous" in ids(f) and "backup.select_all" in ids(f)


def test_retention_short():
    f = m.check(load_json("backup", "plan-good.json"), retention_days=2555)
    assert "backup.retention_short" in ids(f)


def test_raw_plan_shape_and_selection():
    f = m.check(
        load_json("backup", "plan-raw-weekly.json"),
        24,
        plan_region="eu-west-1",
        selections=load_json("backup", "selection-empty.json"),
    )
    got = ids(f)
    assert {
        "backup.no_selection",
        "backup.rpo_missed",
        "backup.start_window",
        "backup.keep_forever",
        "backup.copy_same_region",
    } <= got


def test_list_selections_counts_as_targets():
    f = m.check(load_json("backup", "plan-good.json"), selections={"BackupSelectionsList": [{"SelectionName": "a"}]})
    assert "backup.no_selection" not in ids(f)


def test_no_rules_and_no_schedule():
    assert ids(m.check({"BackupPlan": {"Rules": []}})) == {"backup.no_rules"}
    f = m.check({"Rules": [{"RuleName": "r", "Lifecycle": {"DeleteAfterDays": 7}}]}, rpo_hours=24)
    assert "backup.no_schedule" in ids(f)


def test_bad_cron_reported():
    assert "backup.bad_schedule" in ids(m.check(load_json("backup", "plan-bad-cron.json")))


def test_cli():
    F = fixture("backup")
    r = run_script(SKILL, SCRIPT, str(F / "plan-weak.json"), "--rpo-hours", "24", "--require-copy")
    assert r.returncode == 1 and "backup.rpo_missed" in r.stdout and "Backup plan prod-daily" in r.stdout
    r = run_script(
        SKILL,
        SCRIPT,
        str(F / "plan-good.json"),
        "--rpo-hours",
        "1",
        "--retention-days",
        "365",
        "--require-copy",
        "--region",
        "eu-west-1",
        "--vaults",
        str(F / "vaults.json"),
        "--json",
    )
    data = json.loads(r.stdout)
    assert r.returncode == 0 and data["plan"] == "prod-standard"
    assert any(x["check"] == "backup.vault_unlocked" for x in data["findings"])  # medium, below --fail-on high
    r = run_script(SKILL, SCRIPT, str(F / "plan-good.json"), "--vaults", str(F / "vaults.json"), "--fail-on", "medium")
    assert r.returncode == 1


def test_cli_errors(tmp_path):
    assert run_script(SKILL, SCRIPT, str(tmp_path / "missing.json")).returncode == 2
    (tmp_path / "x.json").write_text("[1]")
    assert run_script(SKILL, SCRIPT, str(tmp_path / "x.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
