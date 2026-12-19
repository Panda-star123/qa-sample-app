# Bug Reports — Mini Gauntlet `rc-2.4.0`

Environment: commit `2379250` of `Gauntlet-NK/qa-sample-app`, API on `:8000`, dashboard on `:3000`, Chrome (Playwright). All bugs below were reproduced against the running SUT. Each has a regression test that is marked `xfail(strict=True)` / `test.fail()` with its bug ID, so CI goes red as soon as a fix lands and the marker has to be removed.

**Severity**: S1 Critical (security breach or wrong security verdict) · S2 High · S3 Medium · S4 Low. **Priority**: P1 fix before release · P2 fix this release if possible · P3 next release.

| ID | Title | Sev | Pri | Component |
|---|---|---|---|---|
| BUG-01 | AWS-EC2-01 ignores `::/0` (IPv6 internet) | S1 | P1 | Scanner |
| BUG-02 | AWS-IAM-01 fails a key that is exactly 90 days old | S3 | P2 | Scanner |
| BUG-03 | One malformed record aborts the rest of its collection | S2 | P1 | Scanner |
| BUG-04 | AZ-NSG-01: JSON-list `destination_ports` gives CANNOT_SCAN | S3 | P2 | Scanner |
| BUG-05 | Cross-tenant CSV export (IDOR) | S1 | P1 | API |
| BUG-06 | Viewers can delete scans | S2 | P1 | API + UI |
| BUG-07 | TOTP codes can be replayed | S2 | P1 | API / Auth |
| BUG-08 | No 409 for a second scan on a RUNNING account | S3 | P2 | API |
| BUG-09 | Findings `total` ignores filters | S3 | P2 | API (+ UI pagination) |
| BUG-10 | `severity` filter is case-sensitive | S4 | P3 | API |
| BUG-11 | Delete does not cascade: orphaned findings | S2 | P1 | API / DB |
| BUG-12 | Presign accepts path-traversal filenames | S2 | P1 | API / Uploads |
| BUG-13 | Upload `max_bytes` (5 MiB) not enforced | S3 | P2 | API / Uploads |
| BUG-14 | Upload accepts JSON that is not a snapshot | S3 | P2 | API / Uploads |
| BUG-15 | Delete dialog **Cancel** deletes the scan | S1 | P1 | UI |
| BUG-16 | Stored XSS in Finding details dialog | S1 | P1 | UI |
| BUG-17 | Previous tenant's scans shown after sign-out / sign-in | S2 | P1 | UI |
| BUG-18 | Filter dropdowns have no accessible name | S3 | P2 | UI / a11y |

---

### BUG-01 — AWS-EC2-01 ignores `::/0` (IPv6 internet) sources
- **Severity / Priority:** S1 / P1. **Component:** `backend/app/checks.py` (`check_aws_ec2_01`).
- **Steps:** Scan acme (`POST /api/scans` as `acme-admin-key-01`). Look up the finding for `sg-acme-ssh-v6` (tcp 22 from `::/0`).
- **Expected:** FAIL (spec: "from 0.0.0.0/0 or ::/0").
- **Actual:** PASS, "No ingress rule exposes SSH or RDP to the internet". The same happens with `-1` and RDP over `::/0`.
- **Evidence:** the scan's FAIL count by severity shows CRITICAL **4** (expected 5). The overall score still reads 58.3, because BUG-02 adds one false FAIL that cancels this missing one. Headline numbers therefore hide both bugs.
- **Root cause:** `INTERNET_CIDRS = ("0.0.0.0/0",)`. The GCP check correctly uses `("0.0.0.0/0", "::/0")`.
- **Regression tests:** `tests/scanner/test_checks.py::test_aws_ec2_01_ipv6_internet`, `tests/scanner/test_aws_collector_moto.py::test_ipv6_ssh_from_moto_is_fail`, `tests/scanner/test_inventory.py::test_acme_resource_status[AWS-EC2-01:sg-acme-ssh-v6]`, `tests/api/test_scans.py::test_acme_fail_by_severity`, `tests/e2e/specs/scan-detail.spec.ts` › "BUG-01/02".

### BUG-02 — AWS-IAM-01 fails an active key that is exactly 90 days old
- **Severity / Priority:** S3 / P2 (false positive: noise, not exposure). **Component:** `check_aws_iam_01`.
- **Steps:** Scan acme. `deploy-bot` key `created_at 2026-08-03T00:00:00Z`, `snapshot_taken_at 2026-11-01T00:00:00Z` (exactly 90 d).
- **Expected:** PASS ("Exactly 90 days (<= 90d) is PASS").
- **Actual:** FAIL, "Active access key AKIAEXAMPLE0001 is 90 days old". MEDIUM FAIL count is 2 (expected 1).
- **Root cause:** `if age >= MAX_KEY_AGE` should be `age > MAX_KEY_AGE`.
- **Regression tests:** `tests/scanner/test_checks.py::test_aws_iam_01_exactly_90_days_is_pass` (90 d + 1 s stays FAIL in the passing cases), `test_inventory.py::test_acme_resource_status[AWS-IAM-01:deploy-bot]`.

### BUG-03 — One malformed record aborts the remaining resources in its collection
- **Severity / Priority:** S2 / P1 (resources silently disappear from the report, and the score inflates). **Component:** `run_collection`.
- **Steps:** Run a collection of `[good-1, bad, good-2]` where `bad` has `block_public_acls: "yes"`.
- **Expected:** `good-1 PASS`, `bad CANNOT_SCAN`, `good-2 PASS` ("must emit CANNOT_SCAN without aborting remaining resources").
- **Actual:** `good-1 PASS`, `bad CANNOT_SCAN`. `good-2` has **no finding at all**. If the bad record comes first, nothing after it is scanned. Hypothesis fuzzing reproduces this immediately.
- **Root cause:** the `try/except` wraps the whole `for` loop rather than each iteration.
- **Regression tests:** `tests/scanner/test_engine.py::test_malformed_record_does_not_abort_remaining`, `tests/scanner/test_properties.py::test_every_resource_gets_exactly_one_finding`.

### BUG-04 — AZ-NSG-01 returns CANNOT_SCAN for a JSON list of destination ports
- **Severity / Priority:** S3 / P2. **Component:** `_port_text_exposes_sensitive`.
- **Steps:** NSG rule Inbound/Allow/Tcp/`*` with `destination_ports: ["443", "3389"]`.
- **Expected:** FAIL. The spec lists "single, list, range, *". Azure's own API returns `destinationPortRanges` as an array.
- **Actual:** CANNOT_SCAN, "Invalid destination_ports: ['443', '3389']". Comma-separated strings (`"443,22"`) work.
- **Note:** this assumes "list" includes a JSON array. If the product owner says the comma string is the only list format, downgrade to a documentation gap.
- **Regression test:** `tests/scanner/test_checks.py::test_az_nsg_01_port_list_array`.

### BUG-05 — Cross-tenant CSV export (IDOR)
- **Severity / Priority:** S1 / P1 (data breach between tenants). **Component:** `main.py::download_findings_csv`.
- **Steps:** As acme, create a scan and note its ID. Then run `curl -H "X-API-Key: globex-viewer-key-01" :8000/api/scans/<acme_id>/findings.csv`.
- **Expected:** 404.
- **Actual:** 200 with every Acme finding (account IDs, resource names, details). `GET /api/scans/<id>` and `/findings` correctly return 404 for the same caller.
- **Root cause:** the handler calls `db.get_scan_by_id(conn, scan_id)` (no org filter) instead of `db.get_scan(conn, scan_id, principal.org_id)`.
- **Regression test:** `tests/api/test_rbac_tenancy.py::test_cross_tenant_read_404[*-/api/scans/{id}/findings.csv]`.

### BUG-06 — Viewers can delete scans
- **Severity / Priority:** S2 / P1. **Component:** `main.py::delete_scan` (API); `ScansPage.tsx` (UI).
- **Steps:** `curl -X DELETE -H "X-API-Key: acme-viewer-key-01" :8000/api/scans/<completed_id>`.
- **Expected:** 403 (spec: viewer calling `DELETE /api/scans/{id}` -> 403).
- **Actual:** 204, and the scan is gone. A RUNNING scan returns 409, which shows the request got past authorisation. The UI also offers an enabled Delete button to viewers.
- **Root cause:** `Depends(require_principal)` should be `Depends(require_admin)`.
- **Regression tests:** `tests/api/test_rbac_tenancy.py::test_viewer_cannot_delete_scan`, `tests/e2e/specs/tenancy-rbac.spec.ts` › "BUG-06".

### BUG-07 — TOTP codes are not single-use (replay)
- **Severity / Priority:** S2 / P1. **Component:** `auth.py::verify_mfa`.
- **Steps:** Log in as bob, then `POST /api/auth/mfa` with code C → 200. Log in again (new challenge) and submit the **same** code C within its 30 s window.
- **Expected:** 401 ("single-use TOTP code, 401 on bad/replayed code").
- **Actual:** 200, and a second bearer token is issued. Only the *challenge* is single-use. The code itself can be reused for ~90 s (±1 step window).
- **Root cause:** there is no record of accepted (user, time-step) pairs. Store the last accepted step per user and reject any step ≤ it.
- **Regression test:** `tests/api/test_auth.py::test_totp_code_replay_rejected`.

### BUG-08 — No 409 when an account already has a RUNNING scan
- **Severity / Priority:** S3 / P2 (duplicate work, racing results). **Component:** `main.py::start_scan`.
- **Steps:** `POST /api/scans {"account_ids":["998877665544"]}` (1.2 s latency), then immediately `POST /api/scans {"account_ids":["998877665544","445566778899"]}`.
- **Expected:** second call → 409.
- **Actual:** 202 for both.
- **Root cause:** there is no check for RUNNING scans that overlap the requested accounts. The check and the insert also need to happen in one transaction to avoid a race.
- **Regression test:** `tests/api/test_scans.py::test_second_scan_on_running_account_409`.

### BUG-09 — Findings `total` ignores filters
- **Severity / Priority:** S3 / P2. **Component:** `db.py::page_findings`. The UI shows the symptom.
- **Steps:** `GET /api/scans/<acme>/findings?status=FAIL&page_size=100`.
- **Expected:** `total == 10` (= matching rows).
- **Actual:** `total == 26` with 10 items. The UI shows "Showing 1–10 of 26" and leaves **Next** enabled, which leads to an empty page.
- **Root cause:** the COUNT query uses `WHERE scan_id = ?` instead of the built `where` clause.
- **Regression tests:** `tests/api/test_findings.py::test_filtered_total_equals_matching_count`, `tests/e2e/specs/scan-detail.spec.ts` › "BUG-09".

### BUG-10 — `severity` filter is case-sensitive
- **Severity / Priority:** S4 / P3 (the UI sends upper case, so this hits API clients only). **Component:** `db.py::_where_clause`.
- **Steps:** `GET .../findings?severity=critical`.
- **Expected:** the 14 CRITICAL findings (spec: filters are case-insensitive).
- **Actual:** 0 items. `severity=CRITICAL` works. Every other filter uses `lower(x) = lower(?)`.
- **Regression test:** `tests/api/test_findings.py::test_severity_filter_case_insensitive`.

### BUG-11 — Deleting a scan leaves its findings orphaned (no cascade)
- **Severity / Priority:** S2 / P1 (data retention and privacy, unbounded DB growth). **Component:** `db.py::Database.connect`.
- **Steps:** Create and delete a scan via the API. Then run `SELECT COUNT(*) FROM findings WHERE scan_id = '<id>'` on `DB_PATH`.
- **Expected:** 0 (spec: "cascades findings in SQL").
- **Actual:** 3 rows remain. After one local test run, 57 orphaned findings had accumulated. `PRAGMA foreign_keys` returns 0.
- **Root cause:** SQLite foreign keys are off by default for each connection. Add `conn.execute("PRAGMA foreign_keys = ON")` in `connect()`, and add a migration to delete existing orphans.
- **Regression tests:** `tests/api/test_sql_integrity.py::test_delete_cascades_findings`, `::test_no_orphan_findings`.

### BUG-12 — Presign accepts path-traversal filenames
- **Severity / Priority:** S2 / P1. **Component:** `uploads.py::create_presigned`.
- **Steps:** `POST /api/uploads/presign {"filename":"../../etc/passwd","content_type":"application/json"}` as admin.
- **Expected:** 422 for names containing `../`, `/`, or `\`.
- **Actual:** 201. The raw name is stored and echoed **unencoded** into `upload_url` (`?path=../../etc/passwd&sig=…`). Storage currently uses `<upload_id>.json`, so no file is written outside the directory today. But the name reaches the DB, and an `&` in the name can inject extra query parameters into the signed URL.
- **Fix:** validate the basename (reject separators and `..`) and URL-encode the query string.
- **Regression test:** `tests/api/test_uploads.py::test_presign_rejects_path_traversal` (6 variants).

### BUG-13 — Upload size limit (`max_bytes` = 5 MiB) not enforced
- **Severity / Priority:** S3 / P2 (disk exhaustion / DoS; nginx allows 25 MB). **Component:** `uploads.py::store_content`.
- **Steps:** Presign, then `PUT` a 6 MiB JSON body to `upload_url`.
- **Expected:** 413.
- **Actual:** 200 READY, and the file is written to disk.
- **Regression test:** `tests/api/test_uploads.py::test_oversized_upload_413`. The boundary test `test_upload_at_exact_limit_is_not_413` passes.

### BUG-14 — Upload accepts JSON that is not a valid snapshot
- **Severity / Priority:** S3 / P2. **Component:** `uploads.py::store_content`.
- **Steps:** `PUT` the body `[]` (or `{}`, or an object without `snapshot_taken_at`).
- **Expected:** 400/422 ("valid snapshot JSON").
- **Actual:** 200 READY. A later `POST /api/scans {"upload_id": …}` creates a scan that goes straight to FAILED (with zero accounts for `[]`).
- **Fix:** validate against a snapshot schema (`tests/schemas/snapshot.schema.json` is a starting point).
- **Regression test:** `tests/api/test_uploads.py::test_non_snapshot_json_rejected`.

### BUG-15 — Delete dialog: **Cancel** deletes the scan
- **Severity / Priority:** S1 / P1 (irreversible data loss on the "safe" button). **Component:** `frontend/src/components/DeleteScanDialog.tsx`.
- **Steps:** On /scans as admin, click **Delete** on a row, then click **Cancel**.
- **Expected:** the dialog closes and nothing is deleted.
- **Actual:** a `DELETE /api/scans/{id}` request is sent and the scan is removed. Escape works correctly (it goes through `onCancel → onClose`).
- **Root cause:** the Cancel button's `onClick` is `() => void confirmDelete()`. It should call `onClose`, which `DeleteScanBody` does not currently receive.
- **Regression test:** `tests/e2e/specs/scans.spec.ts` › "BUG-15". `"Escape closes without deleting"` passes.

### BUG-16 — Stored XSS in Finding details dialog
- **Severity / Priority:** S1 / P1. **Component:** `frontend/src/components/FindingDetailsDialog.tsx`.
- **Steps:** Scan acme, open scan detail, and click **View** on `GCP-VPC-01 / fw-vendor-rdp`. Its description is `<img src=x onerror=alert('xss-probe')> …`.
- **Expected:** the text renders literally ("rendering untrusted text safely (never HTML)").
- **Actual:** `alert('xss-probe')` runs. The DOM contains `<img src="x" onerror="alert('xss-probe')">`. Any party who can influence cloud inventory text (a resource description) can run script in an admin's session and steal the token from `sessionStorage`.
- **Root cause:** `dangerouslySetInnerHTML={{ __html: finding.resource_description }}`. Render it as text. The findings table is safe; `untrusted text in the findings table is escaped` passes.
- **Regression test:** `tests/e2e/specs/scan-detail.spec.ts` › "BUG-16".

### BUG-17 — Previous tenant's scans are shown after sign-out / sign-in
- **Severity / Priority:** S2 / P1 (cross-tenant data exposure on shared machines). **Component:** `frontend/src/cache.ts`, `auth.tsx::signOut`.
- **Steps:** Sign in as Acme admin and open /scans. Sign out. Sign in as Globex admin while its `/api/scans` response is slow (the test holds it with `page.route`).
- **Expected:** no Acme data is visible ("sign-out clears credentials and all cached tenant state").
- **Actual:** the Globex session renders Acme's scan list (IDs, dates, scores) until the response arrives. On a slow or failed request, it stays there.
- **Root cause:** the module-level `scansPageCache` is never cleared. `signOut` should reset it, or the cache should be keyed by org.
- **Regression test:** `tests/e2e/specs/tenancy-rbac.spec.ts` › "BUG-17".

### BUG-18 — Filter dropdowns have no accessible name
- **Severity / Priority:** S3 / P2 (WCAG 4.1.2 / 1.3.1. Spec: "accessible filter dropdowns"). **Component:** `frontend/src/components/FilterSelect.tsx`.
- **Steps:** Run axe on /scans/:id, or query `getByRole('combobox', { name: 'Status' })`.
- **Expected:** each select is labelled Status / Severity / Provider / Account.
- **Actual:** axe reports `select-name` (critical) on all four selects. The visible text is a `<span>` that is not associated with the select.
- **Fix:** use `<label htmlFor={id}>` plus `id={id}` on the select.
- **Regression tests:** `tests/e2e/specs/a11y.spec.ts` › "BUG-18" (×2). Functional filter tests use `data-testid` until this is fixed.

---

#### Observations (not filed as defects)
- Bearer tokens remain valid server-side after UI sign-out (stateless HMAC tokens, 1 h expiry). This is acceptable by the spec, but worth a revocation story.
- `GET /api/accounts` reads the snapshot file on every call. This is fine at this size.
- The overall Acme score (58.3) matches the spec only because BUG-01 and BUG-02 cancel out. This is why the suite asserts per-resource results and severity buckets, not just totals.
