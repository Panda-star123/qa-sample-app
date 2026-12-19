"""Scan lifecycle: validation, 409 concurrency, listing/pagination, summary maths, delete."""

import time

import pytest
from jsonschema import Draft202012Validator

from tests.api.conftest import SCHEMAS, run_scan, wait_for_idle, wait_for_scan
from tests.expected_results import (
    ACME_ACCOUNT_SCORES,
    ACME_ACCOUNTS,
    ACME_COUNTS,
    ACME_FAIL_BY_SEVERITY,
    ACME_SCORE,
    AWS_PROD,
    AWS_SANDBOX,
    GLOBEX_COUNTS,
    GLOBEX_SCORE,
)

SCAN_SCHEMA = {"$ref": "#/$defs/scan", "$defs": SCHEMAS["$defs"]}


def validate_scan(scan):
    Draft202012Validator(SCAN_SCHEMA).validate(scan)


def test_checks_catalog(acme_viewer):
    checks = {c["id"]: c["severity"] for c in acme_viewer.get("/api/checks").json()}
    assert checks == {
        "AWS-S3-01": "HIGH",
        "AWS-EC2-01": "CRITICAL",
        "AWS-IAM-01": "MEDIUM",
        "AZ-NSG-01": "CRITICAL",
        "GCP-GCS-01": "HIGH",
        "GCP-GCS-02": "LOW",
        "GCP-VPC-01": "CRITICAL",
    }


def test_accounts_list(acme_viewer):
    accounts = acme_viewer.get("/api/accounts").json()
    assert [a["account_id"] for a in accounts] == ACME_ACCOUNTS
    assert {a["provider"] for a in accounts} == {"aws", "azure", "gcp"}


# ---------------------------------------------------------------- start scan
def test_start_scan_returns_202_running(acme_admin):
    wait_for_idle(acme_admin)
    r = acme_admin.post("/api/scans", json={"account_ids": [AWS_SANDBOX]})
    assert r.status_code == 202
    body = r.json()
    validate_scan(body)
    assert body["status"] == "RUNNING"
    assert body["finished_at"] is None
    assert body["score"] is None
    wait_for_scan(acme_admin, body["id"])


@pytest.mark.parametrize(
    "body",
    [
        {"account_ids": []},
        {"account_ids": [AWS_PROD, AWS_PROD]},
        {"account_ids": ["000000000000"]},
        {"account_ids": [AWS_PROD, "102030405060"]},
        {"account_ids": "445566778899"},
    ],
    ids=["empty", "duplicate", "unknown", "mixed-foreign", "not-a-list"],
)
def test_start_scan_validation_422(acme_admin, body):
    assert acme_admin.post("/api/scans", json=body).status_code == 422


@pytest.mark.slow
@pytest.mark.xfail(strict=True, reason="BUG-08: no 409 when an account already has a RUNNING scan")
def test_second_scan_on_running_account_409(acme_admin):
    wait_for_idle(acme_admin)
    first = acme_admin.post("/api/scans", json={"account_ids": [AWS_SANDBOX]})  # 1.2 s simulated latency
    assert first.status_code == 202
    try:
        second = acme_admin.post("/api/scans", json={"account_ids": [AWS_SANDBOX, AWS_PROD]})
        assert second.status_code == 409
    finally:
        wait_for_idle(acme_admin)


@pytest.mark.slow
def test_scans_on_disjoint_accounts_may_run_together(acme_admin):
    wait_for_idle(acme_admin)
    a = acme_admin.post("/api/scans", json={"account_ids": [AWS_SANDBOX]})
    b = acme_admin.post("/api/scans", json={"account_ids": [AWS_PROD]})
    assert (a.status_code, b.status_code) == (202, 202)
    wait_for_idle(acme_admin)


# ---------------------------------------------------------------- summary maths
def test_acme_scan_summary(acme_scan):
    validate_scan(acme_scan)
    assert acme_scan["status"] == "COMPLETED"
    assert acme_scan["account_ids"] == ACME_ACCOUNTS
    assert acme_scan["counts"] == ACME_COUNTS
    assert acme_scan["score"] == ACME_SCORE
    assert acme_scan["account_scores"] == ACME_ACCOUNT_SCORES
    assert acme_scan["finished_at"] >= acme_scan["started_at"]


@pytest.mark.xfail(strict=True, reason="BUG-01/BUG-02: CRITICAL under-counted, MEDIUM over-counted")
def test_acme_fail_by_severity(acme_scan):
    assert acme_scan["fail_by_severity"] == ACME_FAIL_BY_SEVERITY


def test_globex_scan_summary(globex_scan):
    assert globex_scan["counts"] == GLOBEX_COUNTS
    assert globex_scan["score"] == GLOBEX_SCORE


def test_scan_of_errors_only_account_scores_na(acme_admin):
    """998877665544 has 1 PASS + 2 CANNOT_SCAN -> 100.0; CANNOT_SCAN is excluded from the score."""
    scan = run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    assert scan["counts"] == {"PASS": 1, "FAIL": 0, "CANNOT_SCAN": 2}
    assert scan["score"] == 100.0


def test_accounts_scanned_concurrently(acme_admin):
    """Four accounts with 0.6-1.2 s simulated latency: serial would be ~3.6 s."""
    scan = run_scan(acme_admin)
    from datetime import datetime

    start = datetime.fromisoformat(scan["started_at"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(scan["finished_at"].replace("Z", "+00:00"))
    assert (end - start).total_seconds() < 2.5


# ---------------------------------------------------------------- list & paginate
def test_list_newest_first_and_paginates(acme_admin, acme_scan):
    run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    full = acme_admin.get("/api/scans", params={"page_size": 100}).json()
    starts = [s["started_at"] for s in full["items"]]
    assert starts == sorted(starts, reverse=True)
    assert full["total"] >= 3

    p1 = acme_admin.get("/api/scans", params={"page": 1, "page_size": 2}).json()
    p2 = acme_admin.get("/api/scans", params={"page": 2, "page_size": 2}).json()
    assert [s["id"] for s in p1["items"] + p2["items"]] == [s["id"] for s in full["items"][:4]]
    assert p1["total"] == full["total"]
    assert (p1["page"], p1["page_size"]) == (1, 2)


@pytest.mark.parametrize(
    "params", [{"page_size": 0}, {"page_size": 101}, {"page": 0}, {"page": -1}, {"page_size": "ten"}]
)
def test_list_pagination_bounds_422(acme_viewer, params):
    assert acme_viewer.get("/api/scans", params=params).status_code == 422


@pytest.mark.parametrize("size", [1, 100])
def test_list_pagination_bounds_ok(acme_viewer, size):
    assert acme_viewer.get("/api/scans", params={"page_size": size}).status_code == 200


def test_list_page_past_end_is_empty(acme_viewer, acme_scan):
    body = acme_viewer.get("/api/scans", params={"page": 9999}).json()
    assert body["items"] == []
    assert body["total"] >= 1


# ---------------------------------------------------------------- delete
def test_delete_scan_204_then_404(acme_admin):
    scan = run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    r = acme_admin.delete(f"/api/scans/{scan['id']}")
    assert r.status_code == 204
    assert r.content == b""
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 404
    assert acme_admin.get(f"/api/scans/{scan['id']}/findings").status_code == 404
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 404


def test_delete_running_scan_409(acme_admin):
    wait_for_idle(acme_admin)
    sid = acme_admin.post("/api/scans", json={"account_ids": [AWS_SANDBOX]}).json()["id"]
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 409
    wait_for_scan(acme_admin, sid)
    time.sleep(0.05)
    assert acme_admin.delete(f"/api/scans/{sid}").status_code == 204
