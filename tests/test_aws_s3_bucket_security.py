import json

from conftest import fixture, load_script, run_script

SKILL = "aws-s3-bucket-security"
SCRIPT = "s3_bucket_audit.py"
m = load_script(SKILL, SCRIPT)
PUBLIC = fixture("s3", "public-bucket")
GOOD = fixture("s3", "good-bucket")


def read_dir(d):
    return {k: (m.read_json(d / f) if (d / f).is_file() else None) for k, f in m.FILES.items()}


def checks(inputs, account=None):
    return {f["check"] for f in m.audit(inputs, account)[0]}


def test_public_bucket_findings():
    got = checks(read_dir(PUBLIC), "111122223333")
    assert {
        "s3.public_write",
        "s3.public_read",
        "s3.public_acl",
        "s3.bucket_pab_off",
        "s3.cross_account",
        "s3.no_tls_deny",
        "s3.versioning_off",
        "s3.full_access_grant",
        "s3.acls_enabled",
        "s3.no_bucket_key",
        "s3.no_access_logging",
        "s3.log_delivery_acl",
    } <= got


def test_good_bucket_only_info():
    findings, not_checked = m.audit(read_dir(GOOD))
    assert {f["severity"] for f in findings} <= {"info"}
    assert not_checked == []


def test_not_checked_reported():
    _, not_checked = m.audit(read_dir(PUBLIC))
    assert set(not_checked) == {"lifecycle", "account_pab"}


def test_cross_account_needs_account_id():
    assert "s3.cross_account" not in checks(read_dir(PUBLIC))


def test_policy_raw_document_accepted():
    pol = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:PutObject", "Resource": "*"}]}
    assert "s3.public_write" in checks({"policy": pol})


def test_conditioned_public_is_info():
    pol = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}},
            }
        ]
    }
    got = checks({"policy": pol})
    assert "s3.conditioned_public" in got and "s3.public_read" not in got


def test_empty_files_mean_off():
    got = checks({"pab": {}, "versioning": {}, "logging": {}, "ownership": {}, "encryption": {}, "policy": {}})
    assert {
        "s3.bucket_pab_off",
        "s3.versioning_off",
        "s3.no_access_logging",
        "s3.acls_enabled",
        "s3.no_default_encryption_config",
        "s3.no_tls_deny",
    } <= got


def test_account_pab_is_medium():
    f = m.check_pab({"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}, "account")
    assert f[0]["check"] == "s3.account_pab_off" and f[0]["severity"] == "medium"


def test_lifecycle_checks():
    got = m.check_lifecycle(
        {"Rules": [{"Status": "Disabled", "AbortIncompleteMultipartUpload": {}}]}, {"Status": "Enabled"}
    )
    assert {f["check"] for f in got} == {"s3.no_abort_multipart", "s3.noncurrent_kept_forever"}
    assert m.check_lifecycle({"Rules": [{"Status": "Enabled", "AbortIncompleteMultipartUpload": {}}]}, None) == []


def test_sse_s3_info():
    enc = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        }
    }
    assert [f["check"] for f in m.check_encryption(enc)] == ["s3.sse_s3"]


def test_cli():
    r = run_script(SKILL, SCRIPT, str(PUBLIC), "--bucket", "media-prod")
    assert r.returncode == 1 and "Bucket media-prod" in r.stdout and "not checked" in r.stdout
    r = run_script(SKILL, SCRIPT, str(GOOD), "--json")
    assert r.returncode == 0 and json.loads(r.stdout)["not_checked"] == []
    r = run_script(SKILL, SCRIPT, "--pab", str(PUBLIC / "public-access-block.json"), "--fail-on", "critical")
    assert r.returncode == 0
    r = run_script(SKILL, SCRIPT, "--acl", str(PUBLIC / "acl.json"), "--fail-on", "critical")
    assert r.returncode == 1


def test_cli_errors(tmp_path):
    assert run_script(SKILL, SCRIPT, str(tmp_path)).returncode == 2
    assert run_script(SKILL, SCRIPT, "--policy", str(tmp_path / "missing.json")).returncode == 2
    (tmp_path / "policy.json").write_text("{bad")
    assert run_script(SKILL, SCRIPT, str(tmp_path)).returncode == 2
    r = run_script(SKILL, SCRIPT, "--help")
    assert r.returncode == 0 and "public-access-block.json" in r.stdout
