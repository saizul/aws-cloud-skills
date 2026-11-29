import json

import pytest

from conftest import fixture, load_json, load_script, run_script

SKILL = "aws-lambda-review"
SCRIPT = "lambda_audit.py"
m = load_script(SKILL, SCRIPT)
FUNCS = load_json("lambda", "functions.json")["Functions"]


def checks(fn):
    return {f["check"] for f in m.check_function(fn)}


def by_name(name):
    return next(f for f in FUNCS if f["FunctionName"] == name)


def test_legacy_function():
    got = checks(by_name("legacy-import"))
    assert {
        "lambda.deprecated_runtime",
        "lambda.secret_in_env",
        "lambda.max_timeout",
        "lambda.min_memory",
        "lambda.x86",
        "lambda.no_tracing",
        "lambda.no_dlq",
        "lambda.single_subnet",
        "lambda.debug_logs",
    } <= got


def test_secret_names_only_and_safe_suffixes():
    f = next(x for x in m.check_function(by_name("legacy-import")) if x["check"] == "lambda.secret_in_env")
    assert "DB_PASSWORD" in f["message"] and "STRIPE_API_KEY" in f["message"]
    assert "DB_SECRET_ARN" not in f["message"] and "TABLE_NAME" not in f["message"]
    assert "value-not-printed" not in json.dumps(m.check_function(by_name("legacy-import")))


def test_good_function_has_no_findings_above_info():
    assert {f["severity"] for f in m.check_function(by_name("orders-api"))} <= {"info"}


def test_failed_and_ending_runtime():
    got = checks(by_name("broken"))
    assert {"lambda.failed_state", "lambda.runtime_ending", "lambda.default_timeout"} <= got


def test_image_function():
    got = checks(by_name("image-fn"))
    assert "lambda.x86" not in got and "lambda.ephemeral" in got and "lambda.deprecated_runtime" not in got


@pytest.mark.parametrize("runtime", ["python3.9", "nodejs18.x", "go1.x", "dotnet6", "ruby2.7", "java8"])
def test_deprecated_runtimes(runtime):
    assert "lambda.deprecated_runtime" in checks({"FunctionName": "x", "Runtime": runtime})


@pytest.mark.parametrize("runtime", ["python3.13", "nodejs22.x", "java21", "provided.al2023"])
def test_supported_runtimes(runtime):
    got = checks({"FunctionName": "x", "Runtime": runtime})
    assert "lambda.deprecated_runtime" not in got and "lambda.runtime_ending" not in got


def test_env_error():
    assert "lambda.env_error" in checks({"FunctionName": "x", "Environment": {"Error": {"ErrorCode": "KMS"}}})


def test_input_shapes():
    assert len(m.functions_from({"Functions": FUNCS})) == 4
    assert m.functions_from(load_json("lambda", "single-config.json"))[0]["FunctionName"] == "orders-api"
    assert m.functions_from({"FunctionName": "a", "Runtime": "python3.13"})[0]["FunctionName"] == "a"
    assert m.functions_from([{"Functions": FUNCS[:1]}, {"Configuration": FUNCS[1]}]) == FUNCS[:2]
    assert m.functions_from({"foo": 1}) == []


def test_resource_policy():
    got = {
        (f["check"], f["message"].split(":")[0])
        for f in m.check_policy("w", load_json("lambda", "webhook-in.policy.json"))
    }
    assert ("lambda.public_url", "statement FunctionURLAllowPublicAccess") in got
    assert ("lambda.service_no_source", "statement s3-invoke") in got
    assert ("lambda.public_invoke", "statement anyone") in got
    assert not any("events" in msg for _, msg in got)


def test_cli():
    r = run_script(SKILL, SCRIPT, str(fixture("lambda", "functions.json")))
    assert r.returncode == 1 and "4 functions" in r.stdout and "value-not-printed" not in r.stdout
    r = run_script(SKILL, SCRIPT, str(fixture("lambda", "single-config.json")), "--json")
    assert r.returncode == 0 and json.loads(r.stdout)["functions"] == 1
    r = run_script(SKILL, SCRIPT, str(fixture("lambda")), "--min-severity", "medium")
    assert "webhook-in" in r.stdout and "[INFO]" not in r.stdout and "[LOW]" not in r.stdout
    r = run_script(
        SKILL,
        SCRIPT,
        str(fixture("lambda", "single-config.json")),
        "--policy",
        str(fixture("lambda", "webhook-in.policy.json")),
    )
    assert r.returncode == 1 and "lambda.public_invoke" in r.stdout


def test_cli_errors(tmp_path):
    (tmp_path / "x.json").write_text('{"nothing": true}')
    assert run_script(SKILL, SCRIPT, str(tmp_path / "x.json")).returncode == 2
    (tmp_path / "bad.policy.json").write_text('{"Policy": "not json"}')
    assert run_script(SKILL, SCRIPT, str(tmp_path / "bad.policy.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
