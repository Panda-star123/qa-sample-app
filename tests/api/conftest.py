"""Black-box API fixtures. Nothing here imports the SUT; everything goes over HTTP or reads DB_PATH.

Environment:
  API_BASE_URL   default http://localhost:8000
  DB_PATH        path to the SUT's SQLite file (SQL tests skip when unset/unreadable)
  MG_<ORG>_<ROLE>_KEY / _EMAIL / _PASSWORD / _TOTP  override the staging credentials
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

API_BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:8000").rstrip("/")
SCAN_TIMEOUT_S = float(os.environ.get("SCAN_TIMEOUT_S", "30"))
SCHEMAS = json.loads((Path(__file__).parents[1] / "schemas" / "api.schemas.json").read_text())


@dataclass(frozen=True)
class Persona:
    org: str
    role: str
    api_key: str
    email: str
    password: str
    totp_secret: str


def _persona(org: str, role: str, key: str, email: str, pw: str, totp: str) -> Persona:
    prefix = f"MG_{org.upper()}_{role.upper()}"
    return Persona(
        org=f"org_{org}",
        role=role,
        api_key=os.environ.get(f"{prefix}_KEY", key),
        email=os.environ.get(f"{prefix}_EMAIL", email),
        password=os.environ.get(f"{prefix}_PASSWORD", pw),
        totp_secret=os.environ.get(f"{prefix}_TOTP", totp),
    )


# Local staging test credentials published in the assignment / SUT README (not secrets).
ACME_ADMIN = _persona("acme", "admin", "acme-admin-key-01", "alice@acme.example", "AcmeAdmin!2026", "JBSWY3DPEHPK3PXP")
ACME_VIEWER = _persona(
    "acme", "viewer", "acme-viewer-key-01", "bob@acme.example", "AcmeViewer!2026", "JBSWY3DPEHPK3PXQ"
)
GLOBEX_ADMIN = _persona(
    "globex", "admin", "globex-admin-key-01", "carol@globex.example", "GlobexAdmin!2026", "JBSWY3DPEHPK3PXR"
)
GLOBEX_VIEWER = _persona(
    "globex", "viewer", "globex-viewer-key-01", "dan@globex.example", "GlobexViewer!2026", "JBSWY3DPEHPK3PXS"
)


def totp(secret: str, at: float | None = None) -> str:
    """RFC 6238 TOTP (SHA1, 30 s, 6 digits) - independent implementation, not the SUT's."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def pytest_collection_modifyitems(items):
    for item in items:
        if "tests/api" in str(item.fspath):
            item.add_marker(pytest.mark.api)


@pytest.fixture(scope="session", autouse=True)
def _api_is_up():
    try:
        r = httpx.get(f"{API_BASE_URL}/api/health", timeout=5)
    except httpx.HTTPError as exc:  # pragma: no cover - environment problem
        pytest.exit(f"API not reachable at {API_BASE_URL}: {exc}", returncode=3)
    assert r.status_code == 200


@pytest.fixture
def anon() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=API_BASE_URL, timeout=15) as c:
        yield c


def client_for(persona: Persona) -> httpx.Client:
    return httpx.Client(base_url=API_BASE_URL, timeout=15, headers={"X-API-Key": persona.api_key})


@pytest.fixture(scope="session")
def acme_admin():
    with client_for(ACME_ADMIN) as c:
        yield c


@pytest.fixture(scope="session")
def acme_viewer():
    with client_for(ACME_VIEWER) as c:
        yield c


@pytest.fixture(scope="session")
def globex_admin():
    with client_for(GLOBEX_ADMIN) as c:
        yield c


@pytest.fixture(scope="session")
def globex_viewer():
    with client_for(GLOBEX_VIEWER) as c:
        yield c


# ---------------------------------------------------------------- scan helpers
def wait_for_idle(client: httpx.Client, timeout: float = SCAN_TIMEOUT_S) -> None:
    """Block until the org has no RUNNING scan, so tests don't trip over each other's 409s."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        items = client.get("/api/scans", params={"page_size": 100}).json()["items"]
        if not any(s["status"] == "RUNNING" for s in items):
            return
        time.sleep(0.25)
    raise AssertionError("org still has RUNNING scans")


def wait_for_scan(client: httpx.Client, scan_id: str, timeout: float = SCAN_TIMEOUT_S) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] != "RUNNING":
            return scan
        time.sleep(0.25)
    raise AssertionError(f"scan {scan_id} still RUNNING after {timeout}s")


def run_scan(client: httpx.Client, body: dict | None = None) -> dict:
    wait_for_idle(client)
    r = client.post("/api/scans", json=body or {})
    assert r.status_code == 202, r.text
    return wait_for_scan(client, r.json()["id"])


@pytest.fixture(scope="session")
def acme_scan(acme_admin) -> dict:
    """One completed full scan of the acme inventory, shared read-only by many tests."""
    scan = run_scan(acme_admin)
    assert scan["status"] == "COMPLETED"
    return scan


@pytest.fixture(scope="session")
def globex_scan(globex_admin) -> dict:
    scan = run_scan(globex_admin)
    assert scan["status"] == "COMPLETED"
    return scan


def all_findings(client: httpx.Client, scan_id: str, **filters) -> list[dict]:
    items, page = [], 1
    while True:
        r = client.get(f"/api/scans/{scan_id}/findings", params={**filters, "page": page, "page_size": 100})
        assert r.status_code == 200, r.text
        batch = r.json()["items"]
        items += batch
        if len(batch) < 100:
            return items
        page += 1


def upload_snapshot(client: httpx.Client, snapshot: dict | bytes, filename: str = "snapshot.json") -> str:
    p = client.post("/api/uploads/presign", json={"filename": filename, "content_type": "application/json"})
    assert p.status_code == 201, p.text
    body = snapshot if isinstance(snapshot, bytes) else json.dumps(snapshot).encode()
    r = client.put(p.json()["upload_url"], content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    return p.json()["upload_id"]


# ---------------------------------------------------------------- database
@pytest.fixture(scope="session")
def db() -> Iterator[sqlite3.Connection]:
    path = os.environ.get("DB_PATH")
    if not path or not Path(path).exists():
        pytest.skip("DB_PATH not set or not readable from the test runner")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()
