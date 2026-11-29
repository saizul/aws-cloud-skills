import json
from urllib.parse import quote

import pytest

from conftest import fixture, load_json, load_script, run_script

SKILL = "aws-iam-policy-review"
SCRIPT = "iam_policy_lint.py"
m = load_script(SKILL, SCRIPT)


def checks(doc, kind="identity"):
    return {(f.check, f.severity) for f in m.lint_document(doc, "t", "p", kind)}


def ids(doc, kind="identity"):
    return {c for c, _ in checks(doc, kind)}


def stmt(**kw):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **kw}]}


def test_admin_is_critical():
    assert ("iam.admin", "critical") in checks(stmt(Action="*", Resource="*"))


def test_admin_with_condition_is_high():
    doc = stmt(Action="*", Resource="*", Condition={"StringEquals": {"aws:RequestedRegion": "eu-west-1"}})
    assert ("iam.admin", "high") in checks(doc)


def test_service_wildcard_severity_depends_on_resource():
    assert ("iam.service_wildcard", "high") in checks(stmt(Action="s3:*", Resource="*"))
    assert ("iam.service_wildcard", "medium") in checks(stmt(Action="s3:*", Resource="arn:aws:s3:::b/*"))


def test_partial_wildcard_is_low():
    assert ("iam.action_wildcard", "low") in checks(stmt(Action="s3:Get*", Resource="arn:aws:s3:::b/*"))


def test_privesc_expands_wildcards():
    found = [f for f in m.lint_document(stmt(Action="iam:Attach*", Resource="*"), "t", "p", "identity")]
    esc = [f for f in found if f.check == "iam.privesc"]
    assert esc and "iam:AttachRolePolicy" in esc[0].message and "iam:AttachUserPolicy" in esc[0].message


def test_passrole_scoped_is_clean():
    doc = stmt(
        Action="iam:PassRole",
        Resource="arn:aws:iam::111122223333:role/app",
        Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
    )
    assert ids(doc) == set()


def test_sensitive_and_write_on_star():
    got = ids(stmt(Action=["secretsmanager:GetSecretValue", "sqs:SendMessage"], Resource="*"))
    assert "iam.sensitive_wildcard_resource" in got and "iam.resource_wildcard" in got


def test_read_only_on_star_is_not_reported():
    assert ids(stmt(Action=["ec2:DescribeInstances", "sts:GetCallerIdentity"], Resource="*")) == set()


def test_not_action_and_not_resource():
    got = ids(stmt(NotAction="iam:*", Resource="*"))
    assert "iam.not_action_allow" in got
    got = ids(stmt(Action="s3:GetObject", NotResource="arn:aws:s3:::secret/*"))
    assert "iam.not_resource_allow" in got


def test_not_action_in_deny_is_fine():
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "NotAction": "iam:ListMFADevices",
                "Resource": "*",
                "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
            }
        ],
    }
    assert ids(doc) == set()


def test_mfa_bool_in_deny():
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
            }
        ],
    }
    assert "iam.mfa_bool" in ids(doc)


def test_public_principal_and_conditioned():
    doc = stmt(Principal="*", Action="s3:GetObject", Resource="arn:aws:s3:::b/*")
    assert ("iam.public_principal", "critical") in checks(doc, "resource")
    doc["Statement"][0]["Condition"] = {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}
    got = ids(doc, "resource")
    assert "iam.public_principal" not in got and "iam.public_principal_conditioned" in got


def test_not_principal():
    assert "iam.not_principal_allow" in ids(stmt(NotPrincipal={"AWS": "x"}, Action="s3:*", Resource="*"), "resource")


def test_oidc_trust_without_sub_and_with_sub():
    role = load_json("iam", "github-oidc-role.json")
    policies = m.extract_policies(role, "f")
    assert policies[0][1] == "trust"
    got = {f.check for f in m.lint_document(policies[0][2], "f", "x", "trust")}
    assert {"iam.oidc_no_sub", "iam.trust_account_root"} <= got
    doc = policies[0][2]
    doc["Statement"][0]["Condition"]["StringLike"] = {
        "token.actions.githubusercontent.com:sub": "repo:o/r:ref:refs/heads/main"
    }
    doc["Statement"][1]["Condition"] = {"StringEquals": {"sts:ExternalId": "x"}}
    assert {f.check for f in m.lint_document(doc, "f", "x", "trust")} == set()


def test_version_empty_duplicate_sid_invalid_effect():
    doc = {
        "Version": "2008-10-17",
        "Statement": [{"Sid": "A", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::b"}] * 2,
    }
    got = ids(doc)
    assert {"iam.version", "iam.duplicate_sid"} <= got
    assert "iam.empty" in ids({"Version": "2012-10-17", "Statement": []})
    assert "iam.invalid" in ids({"Version": "2012-10-17", "Statement": [{"Effect": "Maybe"}, "x"]})


def test_size_limit():
    doc = stmt(Action=[f"s3:Action{i:04d}LongNameForPadding" for i in range(300)], Resource="arn:aws:s3:::b")
    assert "iam.size" in ids(doc)


def test_decode_document_variants():
    doc = {"Version": "2012-10-17", "Statement": []}
    assert m.decode_document(doc) == doc
    assert m.decode_document(json.dumps(doc)) == doc
    assert m.decode_document(quote(json.dumps(doc))) == doc
    assert m.decode_document("not json") is None


def test_extract_shapes():
    doc = stmt(Action="s3:GetObject", Resource="*")
    assert m.extract_policies({"PolicyVersion": {"Document": quote(json.dumps(doc))}}, "f")[0][2] == doc
    assert m.extract_policies({"PolicyName": "n", "PolicyDocument": doc}, "f")[0][0] == "n"
    bucket = {"Policy": json.dumps(stmt(Principal="*", Action="s3:GetObject", Resource="*"))}
    assert m.extract_policies(bucket, "f")[0][1] == "resource"
    assert len(m.extract_policies([doc, doc], "f")) == 2
    assert m.extract_policies({"Something": 1}, "f") == []


def test_authorization_details():
    findings, count, errors = m.lint_paths([str(fixture("iam", "authorization-details.json"))])
    assert errors == [] and count == 5
    got = {(f.check, f.policy) for f in findings}
    assert ("iam.privesc", "role/app-runtime inline escalate") in got
    assert ("iam.broad_managed_policy", "role/app-runtime") in got
    assert ("iam.mfa_bool", "user/legacy-ci inline mfa") in got
    assert ("iam.duplicate_sid", "managed/old-version") in got
    # AWS managed policy content and service-linked roles are skipped
    assert not any(f.policy.startswith("managed/AdministratorAccess") for f in findings)
    assert not any("AWSServiceRoleForSupport" in f.policy for f in findings)


def test_least_privilege_fixture_is_clean():
    findings, count, _ = m.lint_paths([str(fixture("iam", "least-privilege.json"))])
    assert count == 1 and findings == []


def test_cli_exit_codes_and_json():
    r = run_script(SKILL, SCRIPT, str(fixture("iam", "least-privilege.json")))
    assert r.returncode == 0 and "0 findings" in r.stdout
    r = run_script(SKILL, SCRIPT, str(fixture("iam")), "--json")
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert data["policies"] >= 8 and any(f["check"] == "iam.admin" for f in data["findings"])
    r = run_script(SKILL, SCRIPT, str(fixture("iam", "lambda-role-broad.json")), "--fail-on", "critical")
    assert r.returncode == 0
    r = run_script(SKILL, SCRIPT, str(fixture("iam", "lambda-role-broad.json")), "--min-severity", "high")
    assert "MEDIUM" not in r.stdout and "HIGH" in r.stdout


def test_cli_stdin_and_errors(tmp_path):
    r = run_script(SKILL, SCRIPT, "-", stdin=json.dumps(stmt(Action="*", Resource="*")))
    assert r.returncode == 1 and "iam.admin" in r.stdout
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    r = run_script(SKILL, SCRIPT, str(bad))
    assert r.returncode == 2 and "error" in r.stderr
    r = run_script(SKILL, SCRIPT, "-", stdin="[1, 2]")
    assert r.returncode == 2


@pytest.mark.parametrize("flag", ["--help"])
def test_help(flag):
    r = run_script(SKILL, SCRIPT, flag)
    assert r.returncode == 0 and "Lint IAM policy JSON" in r.stdout
