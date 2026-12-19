"""jsonschema validation of shipped inventories and negative schema cases."""

import copy

import pytest
from jsonschema import Draft202012Validator, ValidationError


@pytest.fixture(scope="module")
def validator(snapshot_schema):
    Draft202012Validator.check_schema(snapshot_schema)
    return Draft202012Validator(snapshot_schema)


@pytest.mark.parametrize("name", ["acme_inventory", "globex_inventory"])
def test_shipped_inventories_match_schema(validator, request, name):
    validator.validate(request.getfixturevalue(name))


def test_inventory_account_ids_are_unique(acme_inventory, globex_inventory):
    ids = [a["account_id"] for inv in (acme_inventory, globex_inventory) for a in inv["accounts"]]
    assert len(ids) == len(set(ids)), "account ids must be unique across tenants"


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda s: s.pop("snapshot_taken_at"), id="no-timestamp"),
        pytest.param(lambda s: s.update(snapshot_taken_at="2026-11-01 00:00"), id="bad-timestamp"),
        pytest.param(lambda s: s.update(accounts=[]), id="no-accounts"),
        pytest.param(lambda s: s["accounts"][0].update(provider="oracle"), id="unknown-provider"),
        pytest.param(lambda s: s["accounts"][0].pop("account_id"), id="no-account-id"),
        pytest.param(lambda s: s["accounts"][0]["resources"].update(s3_buckets={}), id="collection-not-list"),
    ],
)
def test_schema_rejects_malformed_snapshot(validator, globex_inventory, mutate):
    snap = copy.deepcopy(globex_inventory)
    mutate(snap)
    with pytest.raises(ValidationError):
        validator.validate(snap)
