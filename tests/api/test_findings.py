"""Findings listing (filters, totals, sort, pagination) and CSV export (filtered rows, formula escaping)."""

import csv
import io

import pytest
from jsonschema import Draft202012Validator

from tests.api.conftest import SCHEMAS, all_findings, run_scan, upload_snapshot
from tests.expected_results import ACME_EXPECTED, ACME_KNOWN_DEVIATIONS, AWS_PROD, AZURE_CORE

STATUS_RANK = {"FAIL": 0, "CANNOT_SCAN": 1, "PASS": 2}
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
FINDING_SCHEMA = {"$ref": "#/$defs/finding", "$defs": SCHEMAS["$defs"]}


def sort_key(f):
    return (STATUS_RANK[f["status"]], SEV_RANK[f["severity"]], f["check_id"], f["resource_id"] or "")


def expected_count(**flt) -> int:
    """Count findings matching filters using the oracle plus the check catalog."""
    sev = {
        "AWS-S3-01": "HIGH",
        "AWS-EC2-01": "CRITICAL",
        "AWS-IAM-01": "MEDIUM",
        "AZ-NSG-01": "CRITICAL",
        "GCP-GCS-01": "HIGH",
        "GCP-GCS-02": "LOW",
        "GCP-VPC-01": "CRITICAL",
    }
    prov = {"AWS": "aws", "AZ-": "azure", "GCP": "gcp"}
    n = 0
    for (check, account, _res), status in ACME_EXPECTED.items():
        row = {
            "status": status,
            "severity": sev[check],
            "provider": prov[check[:3]],
            "account_id": account,
            "check_id": check,
        }
        if all(row[k].lower() == v.lower() for k, v in flt.items()):
            n += 1
    return n


@pytest.fixture(scope="module")
def findings(acme_viewer, acme_scan):
    return all_findings(acme_viewer, acme_scan["id"])


def get(client, scan_id, **params):
    r = client.get(f"/api/scans/{scan_id}/findings", params=params)
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- content & sort
def test_every_finding_matches_schema(findings):
    v = Draft202012Validator(FINDING_SCHEMA)
    for f in findings:
        v.validate(f)


def test_findings_match_oracle(findings):
    actual = {(f["check_id"], f["account_id"], f["resource_id"]): f["status"] for f in findings}
    assert actual.keys() == ACME_EXPECTED.keys()
    mismatches = {k for k in ACME_EXPECTED if actual[k] != ACME_EXPECTED[k]}
    # Only the documented defects may deviate; anything else is a new regression.
    assert mismatches <= set(ACME_KNOWN_DEVIATIONS), mismatches - set(ACME_KNOWN_DEVIATIONS)


@pytest.mark.xfail(strict=True, reason="BUG-01/BUG-02: see BUG_REPORTS.md")
def test_findings_match_oracle_exactly(findings):
    actual = {(f["check_id"], f["account_id"], f["resource_id"]): f["status"] for f in findings}
    assert actual == ACME_EXPECTED


def test_default_sort_order(findings):
    assert findings == sorted(findings, key=sort_key)


def test_untrusted_description_returned_verbatim(findings):
    [rdp] = [f for f in findings if f["resource_id"] == "fw-vendor-rdp"]
    assert rdp["resource_description"] == "<img src=x onerror=alert('xss-probe')> vendor temp rule"


# ---------------------------------------------------------------- filters
@pytest.mark.parametrize(
    "flt",
    [
        {"status": "FAIL"},
        {"status": "fail"},
        {"status": "Cannot_Scan"},
        {"provider": "AWS"},
        {"provider": "azure"},
        {"account_id": AZURE_CORE.upper()},
        {"check_id": "gcp-gcs-02"},
        {"status": "fail", "provider": "gcp"},
        {"status": "PASS", "account_id": AWS_PROD, "check_id": "AWS-S3-01"},
    ],
    ids=lambda f: "&".join(f"{k}={v}" for k, v in f.items()),
)
def test_filters_case_insensitive_items(acme_viewer, acme_scan, flt):
    items = all_findings(acme_viewer, acme_scan["id"], **flt)
    assert items, "filter returned no rows"
    for f in items:
        for k, v in flt.items():
            assert f[k].lower() == v.lower()


@pytest.mark.parametrize(
    "flt",
    [
        {"provider": "AZURE"},
        {"check_id": "gcp-gcs-02"},
        {"status": "cannot_scan"},
        {"status": "FAIL", "provider": "gcp"},
        {"account_id": AZURE_CORE},
    ],
    ids=lambda f: "&".join(f"{k}={v}" for k, v in f.items()),
)
def test_filtered_row_count_matches_oracle(acme_viewer, acme_scan, flt):
    """Filters chosen so that no known-defect resource is in the result set."""
    assert len(all_findings(acme_viewer, acme_scan["id"], **flt)) == expected_count(**flt)


@pytest.mark.xfail(strict=True, reason="BUG-10: severity filter is case-sensitive")
@pytest.mark.parametrize("value", ["critical", "High"])
def test_severity_filter_case_insensitive(acme_viewer, acme_scan, value):
    items = all_findings(acme_viewer, acme_scan["id"], severity=value)
    assert items
    assert all(f["severity"] == value.upper() for f in items)


def test_severity_filter_exact_case(acme_viewer, acme_scan):
    items = all_findings(acme_viewer, acme_scan["id"], severity="LOW")
    assert [f["check_id"] for f in items] == ["GCP-GCS-02", "GCP-GCS-02"]


def test_unknown_filter_value_returns_empty(acme_viewer, acme_scan):
    assert get(acme_viewer, acme_scan["id"], provider="oracle")["items"] == []


def test_unfiltered_total_equals_count(acme_viewer, acme_scan, findings):
    assert get(acme_viewer, acme_scan["id"])["total"] == len(findings) == len(ACME_EXPECTED)


@pytest.mark.xfail(strict=True, reason="BUG-09: total ignores filters and always returns the unfiltered count")
@pytest.mark.parametrize("flt", [{"status": "FAIL"}, {"provider": "azure"}, {"check_id": "AWS-S3-01"}])
def test_filtered_total_equals_matching_count(acme_viewer, acme_scan, flt):
    body = get(acme_viewer, acme_scan["id"], **flt, page_size=100)
    assert body["total"] == len(body["items"])


# ---------------------------------------------------------------- pagination
def test_pages_concatenate_to_full_list(acme_viewer, acme_scan, findings):
    pages = [get(acme_viewer, acme_scan["id"], page=p, page_size=7)["items"] for p in range(1, 5)]
    assert [f["id"] for page in pages for f in page] == [f["id"] for f in findings]
    assert [len(p) for p in pages] == [7, 7, 7, 5]


def test_page_past_end_empty(acme_viewer, acme_scan):
    assert get(acme_viewer, acme_scan["id"], page=50)["items"] == []


@pytest.mark.parametrize("params", [{"page_size": 0}, {"page_size": 101}, {"page": 0}])
def test_findings_pagination_bounds(acme_viewer, acme_scan, params):
    assert acme_viewer.get(f"/api/scans/{acme_scan['id']}/findings", params=params).status_code == 422


# ---------------------------------------------------------------- CSV
def read_csv(client, scan_id, **flt) -> list[dict]:
    r = client.get(f"/api/scans/{scan_id}/findings.csv", params=flt)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    return list(csv.DictReader(io.StringIO(r.text)))


def test_csv_exports_all_rows_not_a_page(acme_viewer, acme_scan, findings):
    rows = read_csv(acme_viewer, acme_scan["id"])
    assert len(rows) == len(findings) > 25
    assert [int(r["id"]) for r in rows] == [f["id"] for f in findings]


@pytest.mark.parametrize("flt", [{"status": "fail"}, {"provider": "GCP"}, {"status": "PASS", "provider": "aws"}])
def test_csv_respects_filters(acme_viewer, acme_scan, flt):
    rows = read_csv(acme_viewer, acme_scan["id"], **flt)
    api = all_findings(acme_viewer, acme_scan["id"], **flt)
    assert [int(r["id"]) for r in rows] == [f["id"] for f in api]


INJECTION_NAMES = ["=cmd|'/C calc'!A0", "+SUM(1,1)", "-2+3", "@SUM(A1)", "\tTAB", "\rCR", "safe-name"]


@pytest.fixture(scope="module")
def injection_scan(acme_admin):
    """Upload a snapshot whose resource names/descriptions are spreadsheet formulas."""
    rules = [
        {
            "name": n,
            "direction": "INGRESS",
            "disabled": False,
            "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
            "description": f"={n}",
        }
        for n in INJECTION_NAMES
    ]
    snap = {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {
                "provider": "gcp",
                "account_id": "=evil-project",
                "name": "evil",
                "simulated_latency_ms": 0,
                "errors": {},
                "resources": {"firewall_rules": rules},
            }
        ],
    }
    scan = run_scan(acme_admin, {"upload_id": upload_snapshot(acme_admin, snap)})
    assert scan["status"] == "COMPLETED"
    return scan


def test_csv_escapes_formula_prefixes(acme_admin, injection_scan):
    rows = read_csv(acme_admin, injection_scan["id"])
    by_res = {r["resource_id"].lstrip("'"): r for r in rows}
    for name in INJECTION_NAMES:
        row = by_res[name]
        if name == "safe-name":
            assert row["resource_id"] == "safe-name"
        else:
            assert row["resource_id"] == "'" + name, repr(row["resource_id"])
        assert row["resource_description"].startswith("'="), "description cell must be escaped"
        assert row["account_id"] == "'=evil-project"


def test_csv_raw_body_has_no_cell_starting_with_formula(acme_admin, injection_scan):
    r = acme_admin.get(f"/api/scans/{injection_scan['id']}/findings.csv")
    for row in csv.reader(io.StringIO(r.text)):
        for cell in row:
            assert not cell.startswith(("=", "+", "-", "@", "\t", "\r")), repr(cell)
