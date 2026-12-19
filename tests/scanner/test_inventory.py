"""End-to-end verification of the shipped acme/globex inventories against the hand-derived oracle."""

from collections import Counter

import pytest
from app.checks import compute_score, scan_snapshot

from tests.expected_results import (
    ACME_ACCOUNT_SCORES,
    ACME_ACCOUNTS,
    ACME_COUNTS,
    ACME_EXPECTED,
    ACME_FAIL_BY_SEVERITY,
    ACME_KNOWN_DEVIATIONS,
    ACME_SCORE,
    GLOBEX_ACCOUNTS,
    GLOBEX_EXPECTED,
    GLOBEX_SCORE,
)


@pytest.fixture(scope="module")
def acme_findings(acme_inventory):
    return scan_snapshot(acme_inventory, ACME_ACCOUNTS)


@pytest.fixture(scope="module")
def acme_actual(acme_findings):
    return {(f.check_id, f.account_id, f.resource_id): f.status for f in acme_findings}


def test_acme_one_finding_per_resource(acme_findings):
    keys = [(f.check_id, f.account_id, f.resource_id) for f in acme_findings]
    assert len(keys) == len(set(keys)), "duplicate findings for a resource"
    assert set(keys) == set(ACME_EXPECTED)


def _params():
    for key, status in ACME_EXPECTED.items():
        marks = []
        if key in ACME_KNOWN_DEVIATIONS:
            bug = ACME_KNOWN_DEVIATIONS[key]
            marks.append(pytest.mark.xfail(strict=True, reason=f"{bug}: see BUG_REPORTS.md"))
        yield pytest.param(key, status, id=f"{key[0]}:{key[2] or 'account-error'}", marks=marks)


@pytest.mark.parametrize(("key", "expected"), list(_params()))
def test_acme_resource_status(acme_actual, key, expected):
    assert acme_actual[key] == expected


def test_acme_totals_and_score(acme_findings):
    counts = Counter(f.status for f in acme_findings)
    assert dict(counts) == ACME_COUNTS
    assert compute_score(counts["PASS"], counts["FAIL"]) == ACME_SCORE


@pytest.mark.xfail(
    strict=True,
    reason="BUG-01/BUG-02: totals look right only because the two wrong results cancel out; "
    "fail_by_severity exposes them (CRITICAL 4 vs 5, MEDIUM 2 vs 1)",
)
def test_acme_fail_by_severity(acme_findings):
    sev = Counter(f.severity for f in acme_findings if f.status == "FAIL")
    assert {k: sev.get(k, 0) for k in ACME_FAIL_BY_SEVERITY} == ACME_FAIL_BY_SEVERITY


def test_acme_account_scores(acme_findings):
    per = {}
    for aid in ACME_ACCOUNTS:
        c = Counter(f.status for f in acme_findings if f.account_id == aid)
        per[aid] = compute_score(c["PASS"], c["FAIL"])
    assert per == ACME_ACCOUNT_SCORES


def test_acme_xss_probe_is_preserved_as_text(acme_findings):
    [rdp] = [f for f in acme_findings if f.resource_id == "fw-vendor-rdp"]
    assert rdp.resource_description.startswith("<img src=x onerror=")


def test_globex_results(globex_inventory):
    findings = scan_snapshot(globex_inventory, GLOBEX_ACCOUNTS)
    actual = {(f.check_id, f.account_id, f.resource_id): f.status for f in findings}
    assert actual == GLOBEX_EXPECTED
    c = Counter(f.status for f in findings)
    assert compute_score(c["PASS"], c["FAIL"]) == GLOBEX_SCORE
