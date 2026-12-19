"""RBAC (viewer vs admin) and cross-tenant isolation (IDOR)."""

import pytest

from tests.api.conftest import run_scan, wait_for_idle
from tests.expected_results import GLOBEX_ACCOUNTS

pytestmark = pytest.mark.security


# ---------------------------------------------------------------- viewer restrictions
def test_viewer_cannot_presign(acme_viewer):
    r = acme_viewer.post("/api/uploads/presign", json={"filename": "a.json", "content_type": "application/json"})
    assert r.status_code == 403


def test_viewer_cannot_upload_content(acme_admin, acme_viewer):
    presigned = acme_admin.post(
        "/api/uploads/presign", json={"filename": "a.json", "content_type": "application/json"}
    ).json()
    r = acme_viewer.put(presigned["upload_url"], content=b"{}")
    assert r.status_code == 403


def test_viewer_cannot_start_scan(acme_viewer):
    assert acme_viewer.post("/api/scans", json={}).status_code == 403


@pytest.mark.xfail(strict=True, reason="BUG-06: DELETE /api/scans/{id} only requires authentication, not admin")
def test_viewer_cannot_delete_scan(acme_admin, acme_viewer):
    scan = run_scan(acme_admin, {"account_ids": ["998877665544"]})
    r = acme_viewer.delete(f"/api/scans/{scan['id']}")
    assert r.status_code == 403
    assert acme_admin.get(f"/api/scans/{scan['id']}").status_code == 200


@pytest.mark.parametrize("path", ["/api/checks", "/api/accounts", "/api/scans", "/api/auth/me"])
def test_viewer_can_read(acme_viewer, path):
    assert acme_viewer.get(path).status_code == 200


def test_viewer_can_read_scan_and_findings(acme_viewer, acme_scan):
    sid = acme_scan["id"]
    assert acme_viewer.get(f"/api/scans/{sid}").status_code == 200
    assert acme_viewer.get(f"/api/scans/{sid}/findings").status_code == 200
    assert acme_viewer.get(f"/api/scans/{sid}/findings.csv").status_code == 200


# ---------------------------------------------------------------- tenant isolation
def test_accounts_are_tenant_scoped(acme_admin, globex_admin):
    acme = {a["account_id"] for a in acme_admin.get("/api/accounts").json()}
    globex = {a["account_id"] for a in globex_admin.get("/api/accounts").json()}
    assert globex == set(GLOBEX_ACCOUNTS)
    assert acme.isdisjoint(globex)


def test_scan_list_is_tenant_scoped(acme_admin, globex_admin, acme_scan, globex_scan):
    acme_ids = {s["id"] for s in acme_admin.get("/api/scans", params={"page_size": 100}).json()["items"]}
    globex_ids = {s["id"] for s in globex_admin.get("/api/scans", params={"page_size": 100}).json()["items"]}
    assert acme_scan["id"] in acme_ids
    assert acme_scan["id"] not in globex_ids
    assert globex_scan["id"] in globex_ids
    assert globex_scan["id"] not in acme_ids


@pytest.mark.parametrize(
    "path",
    [
        "/api/scans/{id}",
        "/api/scans/{id}/findings",
        pytest.param(
            "/api/scans/{id}/findings.csv",
            marks=pytest.mark.xfail(strict=True, reason="BUG-05: CSV export does not check the scan's org"),
        ),
    ],
)
@pytest.mark.parametrize("who", ["globex_admin", "globex_viewer"])
def test_cross_tenant_read_404(request, acme_scan, path, who):
    client = request.getfixturevalue(who)
    r = client.get(path.format(id=acme_scan["id"]))
    assert r.status_code == 404
    assert "445566778899" not in r.text


def test_cross_tenant_delete_404_and_scan_survives(acme_admin, globex_admin, acme_scan):
    assert globex_admin.delete(f"/api/scans/{acme_scan['id']}").status_code == 404
    assert acme_admin.get(f"/api/scans/{acme_scan['id']}").status_code == 200


def test_unknown_scan_404(acme_admin):
    assert acme_admin.get("/api/scans/scn_000000000000").status_code == 404
    assert acme_admin.get("/api/scans/scn_000000000000/findings.csv").status_code == 404


def test_foreign_account_in_scan_request_422(globex_admin):
    wait_for_idle(globex_admin)
    r = globex_admin.post("/api/scans", json={"account_ids": ["445566778899"]})
    assert r.status_code == 422


def test_cross_tenant_upload_is_invisible(acme_admin, globex_admin):
    presigned = acme_admin.post(
        "/api/uploads/presign", json={"filename": "a.json", "content_type": "application/json"}
    ).json()
    r = globex_admin.put(presigned["upload_url"], content=b"{}")
    assert r.status_code in (403, 404)
    wait_for_idle(globex_admin)
    r = globex_admin.post("/api/scans", json={"upload_id": presigned["upload_id"]})
    assert r.status_code == 422
