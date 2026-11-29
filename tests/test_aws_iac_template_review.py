import json
import sys

import pytest

from conftest import fixture, load_script, run_script

SKILL = "aws-iac-template-review"
SCRIPT = "cfn_review.py"
m = load_script(SKILL, SCRIPT)
BAD = fixture("cfn", "cdk.out", "OrdersStack.template.json")
GOOD = fixture("cfn", "good.template.json")


def review(path):
    return m.review(m.load_template(path))


def pairs(fs):
    return {(f["check"], f["resource"].split(" ")[0]) for f in fs}


def test_bad_template_findings():
    got = pairs(review(BAD))
    expected = {
        ("cfn.s3_public_acl", "Uploads"),
        ("cfn.s3_public_access_block", "Uploads"),
        ("cfn.s3_versioning", "Uploads"),
        ("cfn.no_retain", "Uploads"),
        ("cfn.s3_public_policy", "UploadsPolicy"),
        ("cfn.s3_no_tls", "UploadsPolicy"),
        ("cfn.rds_public", "Db"),
        ("cfn.rds_unencrypted", "Db"),
        ("cfn.rds_no_backups", "Db"),
        ("cfn.rds_deletion_protection", "Db"),
        ("cfn.literal_secret", "Db"),
        ("cfn.ddb_no_pitr", "OrdersTable"),
        ("cfn.no_retain", "OrdersTable"),
        ("cfn.sg_world_sensitive", "DbSg"),
        ("cfn.sg_world_port", "DbSg"),
        ("cfn.iam_admin", "AppRole"),
        ("cfn.iam_service_wildcard", "AppRole"),
        ("cfn.iam_admin_managed", "AppRole"),
        ("cfn.iam_user", "CiUser"),
        ("cfn.iam_access_key", "CiKey"),
        ("cfn.lambda_deprecated_runtime", "Fn"),
        ("cfn.literal_secret", "Fn"),
        ("cfn.log_retention", "Logs"),
        ("cfn.ebs_unencrypted", "Vol"),
        ("cfn.ebs_gp2", "Vol"),
        ("cfn.imdsv1", "Lt"),
        ("cfn.kms_rotation", "Key"),
        ("cfn.alb_http", "Http"),
        ("cfn.sqs_no_dlq", "Queue"),
        ("cfn.literal_secret", "Webhook"),
        ("cfn.param_secret_default", "DbPassword"),
        ("cfn.param_no_echo", "DbPassword"),
    }
    assert expected <= got, expected - got
    assert ("cfn.param_no_echo", "ApiTokenSecretName") not in got  # "name" is safe
    assert ("cfn.no_retain", "Key") not in got  # DeletionPolicy Retain


def test_secret_values_never_in_output():
    text = json.dumps(review(BAD))
    assert "Passw0rd" not in text and "dummy-dummy" not in text and "fakevalue123" not in text and "please" not in text


def test_cdk_path_in_label():
    labels = {f["resource"] for f in review(BAD)}
    assert "Db (OrdersStack/Db/Resource)" in labels


def test_good_template_is_clean():
    assert review(GOOD) == []


def test_rds_cluster_member_skips_instance_checks():
    tpl = {"Resources": {"I": {"Type": "AWS::RDS::DBInstance", "Properties": {"DBClusterIdentifier": {"Ref": "C"}}}}}
    assert m.review(tpl) == []


def test_dlq_detection():
    tpl = {
        "Resources": {
            "Dlq": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Q": {
                "Type": "AWS::SQS::Queue",
                "Properties": {"RedrivePolicy": {"deadLetterTargetArn": {"Fn::GetAtt": ["Dlq", "Arn"]}}},
            },
        }
    }
    assert m.review(tpl) == []


def test_https_redirect_listener_ok():
    tpl = {
        "Resources": {
            "L": {
                "Type": "AWS::ElasticLoadBalancingV2::Listener",
                "Properties": {"Protocol": "HTTP", "DefaultActions": [{"Type": "redirect"}]},
            },
            "D": {
                "Type": "AWS::CloudFront::Distribution",
                "Properties": {"DistributionConfig": {"DefaultCacheBehavior": {"ViewerProtocolPolicy": "allow-all"}}},
            },
        }
    }
    assert pairs(m.review(tpl)) == {("cfn.cloudfront_http", "D")}


@pytest.mark.parametrize(
    "runtime,deprecated",
    [
        ("nodejs16.x", True),
        ("nodejs20.x", False),
        ("python3.8", True),
        ("python3.13", False),
        ("go1.x", True),
        ("provided.al2023", False),
    ],
)
def test_runtime_regex(runtime, deprecated):
    assert bool(m.DEPRECATED_RUNTIME.match(runtime)) is deprecated


def test_yaml_short_form_tags():
    pytest.importorskip("yaml")
    tpl = m.load_template(fixture("cfn", "sam-template.yaml"))
    assert tpl["Resources"]["Ingress"]["Properties"]["GroupId"] == {"Ref": "AppSg"}
    assert tpl["Resources"]["Data"]["Properties"]["BucketName"] == {"Fn::Sub": "${AWS::StackName}-data"}
    got = pairs(m.review(tpl))
    assert ("cfn.sg_world_sensitive", "Ingress") in got and ("cfn.iam_service_wildcard", "Role") in got


def test_yaml_without_pyyaml(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(ValueError, match="install PyYAML"):
        m.load_template(fixture("cfn", "sam-template.yaml"))


def test_collect_skips_cdk_manifests():
    files = {p.name for p in m.collect([str(fixture("cfn", "cdk.out"))])}
    assert "OrdersStack.template.json" in files and "manifest.json" not in files


def test_cli():
    r = run_script(SKILL, SCRIPT, str(fixture("cfn", "cdk.out")))
    assert r.returncode == 1 and "1 template(s)" in r.stdout and "Passw0rd" not in r.stdout
    r = run_script(SKILL, SCRIPT, str(GOOD), "--json")
    assert r.returncode == 0 and json.loads(r.stdout)["findings"] == []
    r = run_script(SKILL, SCRIPT, str(BAD), "--fail-on", "critical", "--min-severity", "critical")
    assert r.returncode == 1 and "[HIGH]" not in r.stdout


def test_cli_errors(tmp_path):
    pytest.importorskip("yaml")
    assert run_script(SKILL, SCRIPT, str(fixture("cfn", "broken.yaml"))).returncode == 2
    (tmp_path / "x.json").write_text('{"not": "a template"}')
    assert run_script(SKILL, SCRIPT, str(tmp_path / "x.json")).returncode == 2
    assert run_script(SKILL, SCRIPT, "--help").returncode == 0
