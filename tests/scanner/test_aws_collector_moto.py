"""AWS collector tests against moto (@mock_aws). No real AWS account or credentials are used."""

import os
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from app.aws_collector import collect_aws_account
from app.checks import scan_snapshot
from jsonschema import Draft202012Validator
from moto import mock_aws

pytestmark = pytest.mark.moto
REGION = "us-east-1"
ACCOUNT = "445566778899"


@pytest.fixture(autouse=True)
def _fake_aws_env(monkeypatch):
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    assert os.environ["AWS_ACCESS_KEY_ID"] == "testing"


def clients():
    return (
        boto3.client("s3", region_name=REGION),
        boto3.client("ec2", region_name=REGION),
        boto3.client("iam", region_name=REGION),
    )


def collect(**kw):
    s3, ec2, iam = clients()
    return collect_aws_account(s3_client=s3, ec2_client=ec2, iam_client=iam, account_id=ACCOUNT, **kw)


def results(snapshot):
    return {(f.check_id, f.resource_id): f.status for f in scan_snapshot(snapshot, [ACCOUNT])}


def put_pab(s3, bucket, **flags):
    cfg = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    cfg.update(flags)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=cfg)


def new_sg(ec2, name, *perms):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    if perms:
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid


def tcp(lo, hi, v4=None, v6=None, proto="tcp"):
    perm = {"IpProtocol": proto, "FromPort": lo, "ToPort": hi}
    if v4:
        perm["IpRanges"] = [{"CidrIp": v4}]
    if v6:
        perm["Ipv6Ranges"] = [{"CidrIpv6": v6}]
    return perm


@mock_aws
def test_collector_output_matches_snapshot_schema(snapshot_schema):
    s3, _, _ = clients()
    s3.create_bucket(Bucket="qa-bucket-1")
    Draft202012Validator(snapshot_schema).validate(collect())


@mock_aws
def test_s3_public_access_block_variants():
    s3, _, _ = clients()
    for b in ("qa-locked", "qa-partial", "qa-none"):
        s3.create_bucket(Bucket=b)
    put_pab(s3, "qa-locked")
    put_pab(s3, "qa-partial", BlockPublicPolicy=False)
    snap = collect()
    buckets = {b["name"]: b["public_access_block"] for b in snap["accounts"][0]["resources"]["s3_buckets"]}
    assert buckets["qa-none"] is None
    assert buckets["qa-partial"]["block_public_policy"] is False
    r = results(snap)
    assert r[("AWS-S3-01", "qa-locked")] == "PASS"
    assert r[("AWS-S3-01", "qa-partial")] == "FAIL"
    assert r[("AWS-S3-01", "qa-none")] == "FAIL"


@mock_aws
def test_security_groups_ipv4_and_ranges():
    _, ec2, _ = clients()
    ssh = new_sg(ec2, "ssh", tcp(22, 22, v4="0.0.0.0/0"))
    rng = new_sg(ec2, "rng", tcp(3000, 4000, v4="0.0.0.0/0"))
    web = new_sg(ec2, "web", tcp(443, 443, v4="0.0.0.0/0"))
    office = new_sg(ec2, "office", tcp(22, 22, v4="198.51.100.0/24"))
    dns = new_sg(ec2, "dns", tcp(53, 53, v4="0.0.0.0/0", proto="udp"))
    r = results(collect())
    assert r[("AWS-EC2-01", ssh)] == "FAIL"
    assert r[("AWS-EC2-01", rng)] == "FAIL"
    assert r[("AWS-EC2-01", web)] == "PASS"
    assert r[("AWS-EC2-01", office)] == "PASS"
    assert r[("AWS-EC2-01", dns)] == "PASS"


@mock_aws
def test_collector_maps_ipv6_ranges_into_cidrs():
    _, ec2, _ = clients()
    gid = new_sg(ec2, "v6", tcp(22, 22, v6="::/0"))
    sgs = {g["group_id"]: g for g in collect()["accounts"][0]["resources"]["security_groups"]}
    assert sgs[gid]["ingress"][0]["cidrs"] == ["::/0"]


@mock_aws
@pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 does not treat ::/0 as internet")
def test_ipv6_ssh_from_moto_is_fail():
    _, ec2, _ = clients()
    gid = new_sg(ec2, "v6", tcp(22, 22, v6="::/0"))
    assert results(collect())[("AWS-EC2-01", gid)] == "FAIL"


@mock_aws
def test_iam_key_age_uses_snapshot_time():
    _, _, iam = clients()
    iam.create_user(UserName="fresh")
    iam.create_access_key(UserName="fresh")
    iam.create_user(UserName="stale")
    key_id = iam.create_access_key(UserName="stale")["AccessKey"]["AccessKeyId"]
    iam.create_user(UserName="disabled")
    old = iam.create_access_key(UserName="disabled")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="disabled", AccessKeyId=old, Status="Inactive")

    snap = collect()
    assert results(snap)[("AWS-IAM-01", "fresh")] == "PASS"

    # Re-age the snapshot: 91 days later the 'stale' key is over the limit, the inactive key still passes.
    users = {u["user_name"]: u for u in snap["accounts"][0]["resources"]["iam_users"]}
    created = datetime.fromisoformat(users["stale"]["access_keys"][0]["created_at"].replace("Z", "+00:00"))
    later = (created + timedelta(days=91)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    snap["snapshot_taken_at"] = later
    r = results(snap)
    assert users["stale"]["access_keys"][0]["key_id"] == key_id
    assert r[("AWS-IAM-01", "stale")] == "FAIL"
    assert r[("AWS-IAM-01", "disabled")] == "PASS"


@mock_aws
def test_iam_client_omitted_means_no_iam_collection():
    s3, ec2, _ = clients()
    snap = collect_aws_account(s3_client=s3, ec2_client=ec2, account_id=ACCOUNT)
    assert "iam_users" not in snap["accounts"][0]["resources"]
    assert not any(f.check_id == "AWS-IAM-01" for f in scan_snapshot(snap, [ACCOUNT]))


class _DeniedClient:
    """Stands in for a boto3 client whose credentials lack permission."""

    def __getattr__(self, _name):
        def _raise(*_a, **_k):
            raise PermissionError("AccessDenied")

        return _raise


@mock_aws
def test_permission_errors_become_cannot_scan():
    s3, ec2, _ = clients()
    snap = collect_aws_account(s3_client=s3, ec2_client=ec2, iam_client=_DeniedClient(), account_id=ACCOUNT)
    acc = snap["accounts"][0]
    assert acc["errors"] == {"iam_users": "PermissionError"}
    findings = [f for f in scan_snapshot(snap, [ACCOUNT]) if f.check_id == "AWS-IAM-01"]
    assert [(f.status, f.resource_id) for f in findings] == [("CANNOT_SCAN", None)]


@mock_aws
def test_snapshot_timestamp_is_recent_utc():
    snap = collect()
    taken = datetime.fromisoformat(snap["snapshot_taken_at"].replace("Z", "+00:00"))
    assert taken.tzinfo is not None
    assert abs((datetime.now(UTC) - taken).total_seconds()) < 60
