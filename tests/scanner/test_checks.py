"""Parametrised spec tests for all 7 checks in the catalog.

Each case is (resource, expected_status). CANNOT_SCAN cases are asserted through run_collection,
because the spec defines CANNOT_SCAN as an engine outcome (an evaluator raising on malformed input).
"""

import copy

import pytest
from app.checks import CHECK_CATALOG, run_collection

from tests.scanner.conftest import TAKEN_AT

CHECKS = {c.id: c for c in CHECK_CATALOG}

ALL_BLOCKED = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}


def evaluate(check_id: str, resource: dict) -> str:
    findings = run_collection(CHECKS[check_id], "acct-1", [resource], TAKEN_AT)
    assert len(findings) == 1, f"one finding per resource expected, got {findings}"
    return findings[0].status


def pab(**overrides):
    block = dict(ALL_BLOCKED)
    block.update(overrides)
    return {"name": "bkt", "public_access_block": block}


# ---------------------------------------------------------------- AWS-S3-01
@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(pab(), "PASS", id="all-four-true"),
        pytest.param(pab(block_public_acls=False), "FAIL", id="one-false"),
        pytest.param(pab(restrict_public_buckets=False, ignore_public_acls=False), "FAIL", id="two-false"),
        pytest.param({"name": "bkt", "public_access_block": None}, "FAIL", id="null-block"),
        pytest.param(
            {"name": "bkt", "public_access_block": {k: True for k in list(ALL_BLOCKED)[:3]}},
            "FAIL",
            id="missing-flag",
        ),
        pytest.param({"name": "bkt"}, "CANNOT_SCAN", id="missing-field"),
        pytest.param(pab(block_public_acls="true"), "CANNOT_SCAN", id="flag-string-not-bool"),
        pytest.param(pab(block_public_policy=1), "CANNOT_SCAN", id="flag-int-not-bool"),
        pytest.param({"name": "bkt", "public_access_block": "on"}, "CANNOT_SCAN", id="block-not-object"),
    ],
)
def test_aws_s3_01(resource, expected):
    assert evaluate("AWS-S3-01", resource) == expected


# ---------------------------------------------------------------- AWS-EC2-01
def sg(*rules):
    return {"group_id": "sg-1", "ingress": list(rules)}


def rule(proto="tcp", lo=22, hi=22, cidrs=("0.0.0.0/0",)):
    return {"protocol": proto, "from_port": lo, "to_port": hi, "cidrs": list(cidrs)}


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(sg(rule()), "FAIL", id="ssh-ipv4"),
        pytest.param(sg(rule(lo=3389, hi=3389)), "FAIL", id="rdp-ipv4"),
        pytest.param(sg(rule(lo=3380, hi=3400)), "FAIL", id="range-covers-rdp"),
        pytest.param(sg(rule(lo=0, hi=65535)), "FAIL", id="range-all-ports"),
        pytest.param(sg(rule(lo=20, hi=21)), "PASS", id="range-below-22"),
        pytest.param(sg(rule(lo=23, hi=3388)), "PASS", id="range-between"),
        pytest.param(sg(rule(proto="-1", lo=None, hi=None)), "FAIL", id="all-protocols"),
        pytest.param(sg(rule(proto="TCP")), "FAIL", id="protocol-uppercase"),
        pytest.param(sg(rule(proto="udp")), "PASS", id="udp-only"),
        pytest.param(sg(rule(cidrs=("10.0.0.0/8",))), "PASS", id="private-cidr"),
        pytest.param(sg(rule(lo=443, hi=443)), "PASS", id="https-only"),
        pytest.param(sg(), "PASS", id="no-ingress"),
        pytest.param(sg(rule(lo="ssh")), "CANNOT_SCAN", id="port-not-number"),
        pytest.param(sg(rule(lo=30, hi=20)), "CANNOT_SCAN", id="inverted-range"),
        pytest.param({"group_id": "sg-1", "ingress": "open"}, "CANNOT_SCAN", id="ingress-not-list"),
    ],
)
def test_aws_ec2_01(resource, expected):
    assert evaluate("AWS-EC2-01", resource) == expected


@pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 ignores ::/0 (IPv6 internet) sources")
@pytest.mark.parametrize(
    "resource",
    [
        pytest.param(sg(rule(cidrs=("::/0",))), id="ssh-ipv6"),
        pytest.param(sg(rule(lo=3389, hi=3389, cidrs=("::/0",))), id="rdp-ipv6"),
        pytest.param(sg(rule(proto="-1", lo=None, hi=None, cidrs=("::/0",))), id="all-protocols-ipv6"),
    ],
)
def test_aws_ec2_01_ipv6_internet(resource):
    assert evaluate("AWS-EC2-01", resource) == "FAIL"


# ---------------------------------------------------------------- AWS-IAM-01
def user(*keys):
    return {"user_name": "u1", "access_keys": list(keys)}


def key(created_at, status="Active"):
    return {"key_id": "AKIA1", "status": status, "created_at": created_at}


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(user(key("2026-08-02T23:59:59Z")), "FAIL", id="90d-plus-1s"),
        pytest.param(user(key("2026-07-01T00:00:00Z")), "FAIL", id="123d"),
        pytest.param(user(key("2026-08-04T00:00:00Z")), "PASS", id="89d"),
        pytest.param(user(key("2026-10-31T00:00:00Z")), "PASS", id="1d"),
        pytest.param(user(key("2020-01-01T00:00:00Z", status="Inactive")), "PASS", id="inactive-old"),
        pytest.param(user(key("2020-01-01T00:00:00Z", status="inactive")), "PASS", id="inactive-lowercase"),
        pytest.param(user(), "PASS", id="no-keys"),
        pytest.param(user(key("2026-10-01T00:00:00Z"), key("2025-01-01T00:00:00Z")), "FAIL", id="second-key-stale"),
        pytest.param(user(key("2026-08-02T18:30:00-05:30")), "FAIL", id="offset-timestamp-stale"),
        pytest.param(user(key("not-a-date")), "CANNOT_SCAN", id="bad-timestamp"),
        pytest.param(user(key("2026-08-01T00:00:00")), "CANNOT_SCAN", id="naive-timestamp"),
        pytest.param(user(key("2026-08-01T00:00:00Z", status="Revoked")), "CANNOT_SCAN", id="unknown-status"),
        pytest.param({"user_name": "u1", "access_keys": None}, "CANNOT_SCAN", id="keys-not-list"),
    ],
)
def test_aws_iam_01(resource, expected):
    assert evaluate("AWS-IAM-01", resource) == expected


@pytest.mark.xfail(strict=True, reason="BUG-02: key exactly 90 days old is FAIL (spec: <= 90d is PASS)")
def test_aws_iam_01_exactly_90_days_is_pass():
    assert evaluate("AWS-IAM-01", user(key("2026-08-03T00:00:00Z"))) == "PASS"


# ---------------------------------------------------------------- AZ-NSG-01
def nsg(*rules):
    return {"name": "nsg-1", "rules": list(rules)}


def azr(ports="22", source="*", direction="Inbound", access="Allow", protocol="Tcp"):
    return {
        "name": "r1",
        "direction": direction,
        "access": access,
        "protocol": protocol,
        "source": source,
        "destination_ports": ports,
    }


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(nsg(azr()), "FAIL", id="ssh-star"),
        pytest.param(nsg(azr(ports="3389", source="Internet")), "FAIL", id="rdp-internet"),
        pytest.param(nsg(azr(source="INTERNET")), "FAIL", id="source-uppercase"),
        pytest.param(nsg(azr(source="Any")), "FAIL", id="source-any"),
        pytest.param(nsg(azr(source="0.0.0.0/0")), "FAIL", id="source-cidr"),
        pytest.param(nsg(azr(ports="443,22")), "FAIL", id="comma-list"),
        pytest.param(nsg(azr(ports="3000-3500")), "FAIL", id="range"),
        pytest.param(nsg(azr(ports="*")), "FAIL", id="all-ports"),
        pytest.param(nsg(azr(ports=22)), "FAIL", id="int-port"),
        pytest.param(nsg(azr(protocol="*")), "FAIL", id="protocol-star"),
        pytest.param(nsg(azr(direction="inbound", access="allow", protocol="tcp")), "FAIL", id="lowercase"),
        pytest.param(nsg(azr(access="Deny")), "PASS", id="deny"),
        pytest.param(nsg(azr(direction="Outbound")), "PASS", id="outbound"),
        pytest.param(nsg(azr(protocol="Udp")), "PASS", id="udp"),
        pytest.param(nsg(azr(source="10.0.0.0/8")), "PASS", id="private-source"),
        pytest.param(nsg(azr(ports="443")), "PASS", id="https"),
        pytest.param(nsg(azr(ports="23-3388")), "PASS", id="range-misses"),
        pytest.param(nsg(azr(ports="")), "CANNOT_SCAN", id="empty-ports"),
        pytest.param(nsg(azr(ports="abc")), "CANNOT_SCAN", id="garbage-ports"),
        pytest.param({"name": "nsg-1", "rules": {}}, "CANNOT_SCAN", id="rules-not-list"),
    ],
)
def test_az_nsg_01(resource, expected):
    assert evaluate("AZ-NSG-01", resource) == expected


@pytest.mark.xfail(strict=True, reason="BUG-04: AZ-NSG-01 returns CANNOT_SCAN for a JSON list of destination_ports")
def test_az_nsg_01_port_list_array():
    assert evaluate("AZ-NSG-01", nsg(azr(ports=["443", "3389"]))) == "FAIL"


# ---------------------------------------------------------------- GCP-GCS-01 / 02
def gcs(bindings=None, ubla=True):
    return {"name": "b1", "uniform_bucket_level_access": ubla, "iam_bindings": bindings or []}


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(gcs([{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]), "FAIL", id="allUsers"),
        pytest.param(
            gcs([{"role": "roles/storage.admin", "members": ["user:a@x", "allAuthenticatedUsers"]}]),
            "FAIL",
            id="allAuthenticatedUsers",
        ),
        pytest.param(gcs([{"role": "roles/storage.admin", "members": ["group:sec@x"]}]), "PASS", id="private"),
        pytest.param(gcs([]), "PASS", id="no-bindings"),
        pytest.param({"name": "b1", "iam_bindings": None}, "CANNOT_SCAN", id="bindings-not-list"),
        pytest.param(gcs([{"role": "r", "members": "allUsers"}]), "CANNOT_SCAN", id="members-not-list"),
    ],
)
def test_gcp_gcs_01(resource, expected):
    assert evaluate("GCP-GCS-01", resource) == expected


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(gcs(ubla=True), "PASS", id="true"),
        pytest.param(gcs(ubla=False), "FAIL", id="false"),
        pytest.param({"name": "b1", "iam_bindings": []}, "CANNOT_SCAN", id="missing"),
        pytest.param(gcs(ubla="true"), "CANNOT_SCAN", id="string"),
        pytest.param(gcs(ubla=None), "CANNOT_SCAN", id="null"),
    ],
)
def test_gcp_gcs_02(resource, expected):
    assert evaluate("GCP-GCS-02", resource) == expected


# ---------------------------------------------------------------- GCP-VPC-01
def fw(allowed=None, ranges=("0.0.0.0/0",), direction="INGRESS", disabled=False):
    return {
        "name": "fw-1",
        "direction": direction,
        "disabled": disabled,
        "source_ranges": list(ranges),
        "allowed": allowed if allowed is not None else [{"IPProtocol": "tcp", "ports": ["22"]}],
    }


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        pytest.param(fw(), "FAIL", id="ssh-ipv4"),
        pytest.param(fw(ranges=("::/0",)), "FAIL", id="ssh-ipv6"),
        pytest.param(fw([{"IPProtocol": "tcp", "ports": ["3389"]}]), "FAIL", id="rdp"),
        pytest.param(fw([{"IPProtocol": "tcp", "ports": ["3000-4000"]}]), "FAIL", id="range"),
        pytest.param(fw([{"IPProtocol": "tcp"}]), "FAIL", id="tcp-omitted-ports"),
        pytest.param(fw([{"IPProtocol": "all"}]), "FAIL", id="all-protocols"),
        pytest.param(fw([{"IPProtocol": "TCP", "ports": ["22"]}]), "FAIL", id="protocol-uppercase"),
        pytest.param({k: v for k, v in fw().items() if k != "disabled"}, "FAIL", id="disabled-omitted"),
        pytest.param(fw(disabled=True), "PASS", id="disabled"),
        pytest.param(fw(direction="EGRESS"), "PASS", id="egress"),
        pytest.param(fw([{"IPProtocol": "udp"}]), "PASS", id="udp"),
        pytest.param(fw([{"IPProtocol": "tcp", "ports": ["443", "8080"]}]), "PASS", id="other-ports"),
        pytest.param(fw(ranges=("35.235.240.0/20",)), "PASS", id="iap-range"),
        pytest.param(fw(disabled="no"), "CANNOT_SCAN", id="disabled-not-bool"),
        pytest.param(fw([{"IPProtocol": "tcp", "ports": "22"}]), "CANNOT_SCAN", id="ports-not-list"),
    ],
)
def test_gcp_vpc_01(resource, expected):
    assert evaluate("GCP-VPC-01", resource) == expected


# ---------------------------------------------------------------- catalog contract
def test_catalog_matches_spec():
    expected = {
        "AWS-S3-01": ("aws", "HIGH", "s3_buckets", "name"),
        "AWS-EC2-01": ("aws", "CRITICAL", "security_groups", "group_id"),
        "AWS-IAM-01": ("aws", "MEDIUM", "iam_users", "user_name"),
        "AZ-NSG-01": ("azure", "CRITICAL", "network_security_groups", "name"),
        "GCP-GCS-01": ("gcp", "HIGH", "gcs_buckets", "name"),
        "GCP-GCS-02": ("gcp", "LOW", "gcs_buckets", "name"),
        "GCP-VPC-01": ("gcp", "CRITICAL", "firewall_rules", "name"),
    }
    actual = {c.id: (c.provider, c.severity, c.collection, c.id_field) for c in CHECK_CATALOG}
    assert actual == expected


def test_fail_details_explain_why():
    findings = run_collection(CHECKS["AWS-EC2-01"], "a", [sg(rule(lo=3380, hi=3400))], TAKEN_AT)
    assert findings[0].status == "FAIL"
    assert "3380-3400" in findings[0].details


def test_evaluators_do_not_mutate_input():
    resource = fw()
    before = copy.deepcopy(resource)
    evaluate("GCP-VPC-01", resource)
    assert resource == before
