"""Scanner engine: scoring, error handling, malformed-record isolation and concurrency."""

import time

import pytest
from app.checks import CHECK_CATALOG, compute_score, run_collection, scan_account, scan_snapshot

from tests.scanner.conftest import SNAPSHOT_TIME, TAKEN_AT, make_account

CHECKS = {c.id: c for c in CHECK_CATALOG}
GOOD_BUCKET = {
    "name": "good",
    "public_access_block": {
        "block_public_acls": True,
        "ignore_public_acls": True,
        "block_public_policy": True,
        "restrict_public_buckets": True,
    },
}


# ---------------------------------------------------------------- score
@pytest.mark.parametrize(
    ("passed", "failed", "expected"),
    [
        (1, 1, 50.0),
        (2, 1, 66.7),
        (1, 2, 33.3),
        (14, 10, 58.3),
        (49, 351, 12.3),  # 12.25 -> half-up gives 12.3 (banker's rounding would give 12.2)
        (1, 7, 12.5),
        (5, 0, 100.0),
        (0, 5, 0.0),
        (1, 0, 100.0),
    ],
)
def test_score_half_up(passed, failed, expected):
    assert compute_score(passed, failed) == expected


def test_score_null_when_nothing_scorable():
    assert compute_score(0, 0) is None


# ---------------------------------------------------------------- errors & missing collections
def test_errors_entry_emits_single_cannot_scan_with_null_resource():
    acc = make_account("aws", "s3_buckets", [GOOD_BUCKET], errors={"iam_users": "AccessDenied"})
    findings = [f for f in scan_account(acc, TAKEN_AT) if f.check_id == "AWS-IAM-01"]
    assert len(findings) == 1
    assert findings[0].status == "CANNOT_SCAN"
    assert findings[0].resource_id is None
    assert "AccessDenied" in findings[0].details


def test_errors_entry_takes_precedence_over_resources():
    acc = make_account("aws", "s3_buckets", [GOOD_BUCKET], errors={"s3_buckets": "Throttling"})
    findings = scan_account(acc, TAKEN_AT)
    assert [(f.check_id, f.status) for f in findings] == [("AWS-S3-01", "CANNOT_SCAN")]


def test_missing_collections_emit_zero_findings():
    acc = make_account("aws", "s3_buckets", [GOOD_BUCKET])
    findings = scan_account(acc, TAKEN_AT)
    assert {f.check_id for f in findings} == {"AWS-S3-01"}


def test_checks_only_run_for_their_provider():
    acc = make_account("azure", "s3_buckets", [GOOD_BUCKET])
    assert scan_account(acc, TAKEN_AT) == []


def test_empty_collection_scores_na():
    acc = make_account("gcp", "gcs_buckets", [])
    assert scan_account(acc, TAKEN_AT) == []
    assert compute_score(0, 0) is None


def test_missing_id_field_is_cannot_scan():
    findings = run_collection(CHECKS["AWS-S3-01"], "a", [{"public_access_block": None}], TAKEN_AT)
    assert [f.status for f in findings] == ["CANNOT_SCAN"]


# ---------------------------------------------------------------- malformed-record isolation
@pytest.mark.xfail(strict=True, reason="BUG-03: one malformed record aborts the rest of its collection")
@pytest.mark.parametrize("bad_index", [0, 1])
def test_malformed_record_does_not_abort_remaining(bad_index):
    bad = {"name": "bad", "public_access_block": {"block_public_acls": "yes"}}
    resources = [dict(GOOD_BUCKET, name="good-1"), dict(GOOD_BUCKET, name="good-2")]
    resources.insert(bad_index, bad)
    findings = run_collection(CHECKS["AWS-S3-01"], "a", resources, TAKEN_AT)
    by_res = {f.resource_id: f.status for f in findings}
    assert by_res == {"good-1": "PASS", "good-2": "PASS", "bad": "CANNOT_SCAN"}


def test_malformed_record_at_end_still_reports_earlier_resources():
    bad = {"name": "bad", "public_access_block": {"block_public_acls": "yes"}}
    findings = run_collection(CHECKS["AWS-S3-01"], "a", [GOOD_BUCKET, bad], TAKEN_AT)
    assert [(f.resource_id, f.status) for f in findings] == [("good", "PASS"), ("bad", "CANNOT_SCAN")]


def test_non_list_collection_is_cannot_scan():
    acc = make_account("aws", "s3_buckets", {"name": "not-a-list"})
    findings = scan_account(acc, TAKEN_AT)
    assert [(f.status, f.resource_id) for f in findings] == [("CANNOT_SCAN", None)]


def test_untrusted_strings_are_carried_verbatim():
    """Inventory text is untrusted: the engine must store it as data, not interpret it."""
    payload = '<script>alert(1)</script>=HYPERLINK("x")'
    rule = {
        "name": "fw-x",
        "direction": "INGRESS",
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        "description": payload,
    }
    [finding] = run_collection(CHECKS["GCP-VPC-01"], "a", [rule], TAKEN_AT)
    assert finding.resource_description == payload


# ---------------------------------------------------------------- concurrency
def _slow_accounts(n: int, latency_ms: int) -> dict:
    return {
        "snapshot_taken_at": SNAPSHOT_TIME,
        "accounts": [
            dict(
                make_account("aws", "s3_buckets", [GOOD_BUCKET], account_id=f"acct-{i}"),
                simulated_latency_ms=latency_ms,
            )
            for i in range(n)
        ],
    }


def test_accounts_scan_concurrently_with_default_four_workers():
    snap = _slow_accounts(4, 400)
    start = time.perf_counter()
    findings = scan_snapshot(snap, [a["account_id"] for a in snap["accounts"]])
    elapsed = time.perf_counter() - start
    assert len(findings) == 4
    # Serial would take >= 1.6 s; four workers in parallel should take roughly one latency period.
    assert elapsed < 1.2, f"expected parallel scan, took {elapsed:.2f}s"


def test_fifth_account_waits_for_a_worker():
    snap = _slow_accounts(5, 300)
    start = time.perf_counter()
    scan_snapshot(snap, [a["account_id"] for a in snap["accounts"]], workers=4)
    assert time.perf_counter() - start >= 0.6


def test_scan_preserves_requested_account_order_and_subset():
    snap = _slow_accounts(3, 0)
    findings = scan_snapshot(snap, ["acct-2", "acct-0"])
    assert [f.account_id for f in findings] == ["acct-2", "acct-0"]
