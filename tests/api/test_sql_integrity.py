"""Direct SQLite assertions (read-only) against DB_PATH: persisted counts and cascade-delete integrity."""

import pytest

from tests.api.conftest import run_scan
from tests.expected_results import AWS_SANDBOX

pytestmark = pytest.mark.sql


def _status_counts(db, scan_id):
    rows = db.execute(
        "SELECT status, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY status", (scan_id,)
    ).fetchall()
    counts = {"PASS": 0, "FAIL": 0, "CANNOT_SCAN": 0}
    counts.update({r["status"]: r["n"] for r in rows})
    return counts


def test_persisted_counts_match_api_summary(db, acme_scan):
    assert _status_counts(db, acme_scan["id"]) == acme_scan["counts"]


def test_persisted_fail_by_severity_matches_api(db, acme_scan):
    rows = db.execute(
        "SELECT severity, COUNT(*) AS n FROM findings WHERE scan_id = ? AND status = 'FAIL' GROUP BY severity",
        (acme_scan["id"],),
    ).fetchall()
    persisted = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0} | {r["severity"]: r["n"] for r in rows}
    assert persisted == acme_scan["fail_by_severity"]


def test_scan_row_is_tenant_tagged(db, acme_scan, globex_scan):
    orgs = dict(db.execute("SELECT id, org_id FROM scans WHERE id IN (?, ?)", (acme_scan["id"], globex_scan["id"])))
    assert orgs == {acme_scan["id"]: "org_acme", globex_scan["id"]: "org_globex"}


def test_completed_scan_has_finished_at_and_no_error(db, acme_scan):
    row = db.execute("SELECT status, finished_at, error FROM scans WHERE id = ?", (acme_scan["id"],)).fetchone()
    assert row["status"] == "COMPLETED"
    assert row["finished_at"]
    assert row["error"] is None


def test_rank_columns_consistent_with_status_and_severity(db, acme_scan):
    bad = db.execute(
        """SELECT COUNT(*) FROM findings WHERE scan_id = ? AND NOT (
             (status='FAIL' AND status_rank=0) OR (status='CANNOT_SCAN' AND status_rank=1)
             OR (status='PASS' AND status_rank=2))""",
        (acme_scan["id"],),
    ).fetchone()[0]
    assert bad == 0


def test_delete_removes_scan_row(db, acme_admin):
    scan = run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    assert _status_counts(db, scan["id"]) == {"PASS": 1, "FAIL": 0, "CANNOT_SCAN": 2}
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert db.execute("SELECT COUNT(*) FROM scans WHERE id = ?", (scan["id"],)).fetchone()[0] == 0


@pytest.mark.xfail(strict=True, reason="BUG-11: ON DELETE CASCADE is inert (PRAGMA foreign_keys is off)")
def test_delete_cascades_findings(db, acme_admin):
    scan = run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    assert acme_admin.delete(f"/api/scans/{scan['id']}").status_code == 204
    left = db.execute("SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)).fetchone()[0]
    assert left == 0


@pytest.mark.xfail(strict=True, reason="BUG-11: orphaned findings accumulate after deletes")
def test_no_orphan_findings(db, acme_admin):
    scan = run_scan(acme_admin, {"account_ids": [AWS_SANDBOX]})
    acme_admin.delete(f"/api/scans/{scan['id']}")
    orphans = db.execute(
        "SELECT COUNT(*) FROM findings f LEFT JOIN scans s ON s.id = f.scan_id WHERE s.id IS NULL"
    ).fetchone()[0]
    assert orphans == 0
