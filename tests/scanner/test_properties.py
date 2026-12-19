"""Stretch goal: Hypothesis property-based fuzzing of the scanner with hostile inventory data."""

import pytest
from app.checks import CHECK_CATALOG, compute_score, scan_account
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.scanner.conftest import TAKEN_AT

json_scalar = st.one_of(st.none(), st.booleans(), st.integers(-70000, 70000), st.text(max_size=8))
json_value = st.recursive(
    json_scalar,
    lambda inner: st.one_of(st.lists(inner, max_size=3), st.dictionaries(st.text(max_size=6), inner, max_size=3)),
    max_leaves=8,
)

COLLECTIONS = sorted({(c.provider, c.collection, c.id_field) for c in CHECK_CATALOG})


@st.composite
def hostile_resource(draw, id_field):
    res = draw(
        st.dictionaries(
            st.sampled_from(
                [
                    "public_access_block",
                    "ingress",
                    "access_keys",
                    "rules",
                    "iam_bindings",
                    "uniform_bucket_level_access",
                    "disabled",
                    "direction",
                    "source_ranges",
                    "allowed",
                    "region",
                ]
            ),
            json_value,
            max_size=5,
        )
    )
    res[id_field] = draw(st.text(min_size=1, max_size=10).filter(str.strip))
    return res


@pytest.mark.parametrize(("provider", "collection", "id_field"), COLLECTIONS)
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(data=st.data())
def test_engine_never_crashes_and_statuses_are_valid(provider, collection, id_field, data):
    resources = data.draw(st.lists(hostile_resource(id_field), max_size=4))
    acc = {"provider": provider, "account_id": "fuzz", "resources": {collection: resources}}
    findings = scan_account(acc, TAKEN_AT)  # must not raise, whatever the input
    assert all(f.status in {"PASS", "FAIL", "CANNOT_SCAN"} for f in findings)
    assert all(isinstance(f.details, str) and f.details for f in findings)


@pytest.mark.xfail(strict=True, reason="BUG-03: findings are lost after the first malformed resource")
@settings(max_examples=200, deadline=None)
@given(resources=st.lists(hostile_resource("name"), min_size=2, max_size=5, unique_by=lambda r: r["name"]))
def test_every_resource_gets_exactly_one_finding(resources):
    acc = {"provider": "aws", "account_id": "fuzz", "resources": {"s3_buckets": resources}}
    findings = scan_account(acc, TAKEN_AT)
    assert sorted(f.resource_id for f in findings) == sorted(r["name"] for r in resources)


@given(st.integers(0, 10_000), st.integers(0, 10_000))
def test_score_bounds_and_precision(passed, failed):
    score = compute_score(passed, failed)
    if passed + failed == 0:
        assert score is None
    else:
        assert 0.0 <= score <= 100.0
        assert round(score, 1) == score
        assert abs(score - 100 * passed / (passed + failed)) <= 0.05 + 1e-9
