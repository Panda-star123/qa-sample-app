"""Scanner unit-test fixtures.

Scanner/collector tests are the only suite allowed to import the SUT (app.checks, app.aws_collector).
The backend package is put on sys.path here so the SUT itself stays untouched.
"""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
DATA_DIR = REPO_ROOT / "data"
SCHEMA_DIR = REPO_ROOT / "tests" / "schemas"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

SNAPSHOT_TIME = "2026-11-01T00:00:00Z"
TAKEN_AT = datetime(2026, 11, 1, tzinfo=UTC)


def pytest_collection_modifyitems(items):
    for item in items:
        if "tests/scanner" in str(item.fspath):
            item.add_marker(pytest.mark.scanner)


@pytest.fixture(scope="session")
def acme_inventory() -> dict:
    return json.loads((DATA_DIR / "acme_inventory.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def globex_inventory() -> dict:
    return json.loads((DATA_DIR / "globex_inventory.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def snapshot_schema() -> dict:
    return json.loads((SCHEMA_DIR / "snapshot.schema.json").read_text(encoding="utf-8"))


def make_account(provider: str, collection: str, resources, *, account_id="acct-1", errors=None) -> dict:
    """Build a one-account snapshot entry holding a single collection."""
    return {
        "provider": provider,
        "account_id": account_id,
        "name": account_id,
        "simulated_latency_ms": 0,
        "errors": errors or {},
        "resources": {collection: resources},
    }
