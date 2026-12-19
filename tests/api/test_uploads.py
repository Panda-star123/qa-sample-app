"""Signed upload hardening: presign validation, signature/expiry, size limit, payload validation."""

import json
from urllib.parse import parse_qs, urlencode, urlparse

import pytest

from tests.api.conftest import run_scan, upload_snapshot

pytestmark = pytest.mark.security
MAX_BYTES = 5 * 1024 * 1024

MINI_SNAPSHOT = {
    "snapshot_taken_at": "2026-11-01T00:00:00Z",
    "accounts": [
        {
            "provider": "aws",
            "account_id": "111122223333",
            "name": "uploaded",
            "simulated_latency_ms": 0,
            "errors": {},
            "resources": {"s3_buckets": [{"name": "up-bkt", "public_access_block": None}]},
        }
    ],
}


def presign(client, filename="snapshot.json", content_type="application/json"):
    return client.post("/api/uploads/presign", json={"filename": filename, "content_type": content_type})


def with_query(url: str, **changes) -> str:
    parsed = urlparse(url)
    q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    q.update({k: str(v) for k, v in changes.items()})
    return f"{parsed.path}?{urlencode(q)}"


def test_presign_contract(acme_admin):
    r = presign(acme_admin)
    assert r.status_code == 201
    body = r.json()
    assert body["max_bytes"] == MAX_BYTES
    assert body["upload_id"] in body["upload_url"]
    q = parse_qs(urlparse(body["upload_url"]).query)
    assert {"sig", "exp"} <= q.keys()


@pytest.mark.parametrize("ctype", ["text/csv", "application/octet-stream", "text/html", "application/JSON "])
def test_presign_rejects_non_json_types(acme_admin, ctype):
    assert presign(acme_admin, content_type=ctype).status_code == 422


@pytest.mark.xfail(strict=True, reason="BUG-12: presign accepts path-traversal / path-separator filenames")
@pytest.mark.parametrize(
    "name", ["../evil.json", "../../etc/passwd", "dir/inner.json", "/abs.json", "..\\win.json", "a\\b.json"]
)
def test_presign_rejects_path_traversal(acme_admin, name):
    assert presign(acme_admin, filename=name).status_code == 422


def test_upload_happy_path_then_scan(acme_admin):
    upload_id = upload_snapshot(acme_admin, MINI_SNAPSHOT)
    scan = run_scan(acme_admin, {"upload_id": upload_id})
    assert scan["status"] == "COMPLETED"
    assert scan["account_ids"] == ["111122223333"]
    assert scan["counts"] == {"PASS": 0, "FAIL": 1, "CANNOT_SCAN": 0}


def _exp(url: str) -> int:
    return int(parse_qs(urlparse(url).query)["exp"][0])


@pytest.mark.parametrize(
    ("tamper", "expected"),
    [
        pytest.param(lambda u: with_query(u, sig="0" * 24), 403, id="bad-sig"),
        pytest.param(lambda u: with_query(u, exp=_exp(u) + 60), 403, id="extended-exp"),
        pytest.param(lambda u: with_query(u, exp=1), 403, id="expired"),
        pytest.param(lambda u: u.replace("/api/uploads/upl_", "/api/uploads/upl_0"), 404, id="unknown-upload-id"),
    ],
)
def test_tampered_or_expired_signature(acme_admin, tamper, expected):
    url = presign(acme_admin).json()["upload_url"]
    r = acme_admin.put(tamper(url), content=json.dumps(MINI_SNAPSHOT).encode())
    assert r.status_code == expected


@pytest.mark.xfail(strict=True, reason="BUG-13: upload content larger than max_bytes is accepted")
def test_oversized_upload_413(acme_admin):
    url = presign(acme_admin).json()["upload_url"]
    payload = json.dumps({"pad": "x" * (MAX_BYTES + 1)}).encode()
    assert acme_admin.put(url, content=payload).status_code == 413


def test_upload_at_exact_limit_is_not_413(acme_admin):
    url = presign(acme_admin).json()["upload_url"]
    snap = dict(MINI_SNAPSHOT)
    base = json.dumps({**snap, "pad": ""}).encode()
    payload = json.dumps({**snap, "pad": "x" * (MAX_BYTES - len(base))}).encode()
    assert len(payload) == MAX_BYTES
    assert acme_admin.put(url, content=payload).status_code == 200


@pytest.mark.parametrize("body", [b"not json", b'{"a": ', b"\xff\xfe\x00"], ids=["text", "truncated", "binary"])
def test_invalid_json_400(acme_admin, body):
    url = presign(acme_admin).json()["upload_url"]
    assert acme_admin.put(url, content=body).status_code == 400


@pytest.mark.xfail(strict=True, reason="BUG-14: upload accepts JSON that is not a valid snapshot")
@pytest.mark.parametrize(
    "body",
    [[], {}, {"accounts": []}, {"snapshot_taken_at": "2026-11-01T00:00:00Z", "accounts": "x"}],
    ids=["array", "empty-object", "no-timestamp", "accounts-not-list"],
)
def test_non_snapshot_json_rejected(acme_admin, body):
    url = presign(acme_admin).json()["upload_url"]
    assert acme_admin.put(url, content=json.dumps(body).encode()).status_code in (400, 422)


def test_scan_with_unready_upload_422(acme_admin):
    upload_id = presign(acme_admin).json()["upload_id"]
    assert acme_admin.post("/api/scans", json={"upload_id": upload_id}).status_code == 422
