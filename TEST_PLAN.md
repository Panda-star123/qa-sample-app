# Test Plan — Mini Gauntlet `rc-2.4.0`

## 1. Scope and approach
The system under test (SUT) is a multi-tenant posture platform: a FastAPI service, a SQLite store, a 7-check scanner and a React dashboard. Testing is **black-box against the spec**, with one exception: scanner and collector unit tests may import `app.checks` and `app.aws_collector`. Expected results come from a hand-derived oracle (`tests/expected_results.py`), never from the SUT's own output. Spec tests that fail because of a confirmed defect are marked `xfail(strict=True)` / `test.fail()` with a `BUG-XX` ID. A fix then turns CI red until the marker is removed. Assertions are never weakened.

Out of scope: real cloud accounts (moto only), browsers other than Chromium, load at production scale (only a p95 smoke check is proposed as a stretch goal).

## 2. Risk matrix

| Area | Likelihood | Impact | Risk | Primary coverage |
|---|---|---|---|---|
| Wrong security verdict (false PASS) | High | Critical | **Very high** | Parametrised check tests, inventory oracle, Hypothesis fuzzing |
| Cross-tenant data leak (API, CSV, UI cache) | Medium | Critical | **Very high** | IDOR matrix (each route × other-tenant role), tenant-switch E2E |
| AuthN/AuthZ bypass (RBAC, MFA replay, rate limit) | Medium | Critical | **High** | `test_auth.py`, `test_rbac_tenancy.py`, viewer E2E |
| Untrusted inventory text → XSS / CSV formula injection | Medium | High | **High** | Crafted-snapshot uploads, CSV prefix tests, XSS E2E |
| Destructive UI actions (delete) | Medium | High | **High** | Delete / Cancel / Escape E2E with network assertions |
| Data integrity (counts, cascade) | Medium | High | **High** | Direct SQLite assertions on `DB_PATH` |
| Upload abuse (traversal, size, schema) | Medium | Medium | Medium | `test_uploads.py` |
| Filters, pagination, sorting, totals | High | Medium | Medium | API filter matrix, UI pagination |
| Concurrency (409, parallel workers) | Medium | Medium | Medium | Timing-bounded API and engine tests |
| Accessibility | High | Medium | Medium | axe on every route and dialog, role/label locators |

## 3. Test pyramid

| Layer | Tool | Count* | Runtime | Runs on |
|---|---|---|---|---|
| Scanner unit + property + moto + schema | pytest, Hypothesis, moto, jsonschema | 173 | ~10 s | every push (no SUT needed) |
| API / security / SQL (black-box) | pytest + httpx, sqlite3 | 146 | ~25–60 s | every push (Docker Compose SUT) |
| E2E + accessibility | Playwright TS, @axe-core/playwright | 53 | ~75 s | every push |

\*including `xfail` / `test.fail` cases that are linked to bugs.

The weight sits at the bottom: every check-edge case runs as a unit test in milliseconds. API tests cover the contract and isolation boundaries. E2E covers only journeys and rendering-specific risks (XSS, cache, dialogs, polling, a11y). The UI uses `page.route` to create loading, empty, 401 and 500 states deterministically, without depending on backend failures.

## 4. Test data and isolation
- **Tenants:** every isolation test pairs an owner (Acme) with an attacker (Globex admin and viewer). Account IDs are disjoint, and a test asserts this.
- **Fixtures:** session-scoped "one completed full scan per tenant" is shared read-only. Tests that mutate (delete, 409) create their own scan on the cheapest account (`998877665544`). Crafted payloads (formula strings, HTML) are uploaded as separate snapshots, never written into `data/`.
- **No cross-test interference:** `wait_for_idle()` runs before every scan start, so a future 409 fix cannot cause cascading failures. MFA tests use a dedicated user per behaviour: alice for happy paths, bob for replay, carol for bad codes, dan for the 60 s rate-limit lockout. The rate-limit test waits out an existing lockout instead of failing.
- **Time:** TOTP is computed independently (RFC 6238). Submissions avoid the last 2 s of a step. Age checks use fixed `snapshot_taken_at` values. E2E uses `timezoneId` to verify local-time rendering.
- **State:** CI runs on a fresh Compose stack each time (`down -v`). E2E runs serially (`workers: 1`) because specs share one scan list.

## 5. Flake-quarantine policy
1. **Zero tolerance at authoring time:** no `waitForTimeout` (enforced by eslint `playwright/no-wait-for-timeout`), web-first assertions only, role/label/test-id locators, and network-driven state via `page.route`.
2. **Detection:** CI runs E2E with `retries: 1`. A test that passes only on retry is reported as *flaky* in the job summary (`scripts/flake_summary.py`) and in the JSON report.
3. **Quarantine:** a test that is flaky twice in 7 days is tagged `@quarantine` and runs in a non-blocking job. It gets a ticket with an owner and a 5-working-day SLA. Quarantine never hides a product bug: if the root cause is in the SUT, it becomes a `BUG-XX` with `test.fail`.
4. **Exit:** 20 consecutive green runs, then the tag is removed. Tests stay in quarantine for at most 2 sprints before they are rewritten or deleted.

## 6. Quality metrics

| Metric | Definition | Target |
|---|---|---|
| Escaped defects | Production bugs per release that an existing spec clause covered | 0 S1/S2. Each escape gets a root-cause review and a regression test |
| Flaky-test rate | Tests that pass only on retry ÷ total runs (7-day window) | < 1 % |
| Critical-journey coverage | Automated journeys among: sign-in (key, MFA), start scan + live poll, view findings + filter, CSV export, delete, tenant switch | 100 % (currently 6 of 6) |
| Spec-clause coverage | Spec bullets with at least one asserting test | 100 % (traceability via test names and bug IDs) |
| Open known-defect count | Number of `xfail` / `test.fail` markers | Trend to 0. S1/S2 = release blockers |
| Mean time to feedback | Push → CI result | < 10 min |

## 7. Gates

| Gate | When | Blocking criteria |
|---|---|---|
| **PR gate** | every pull request | ruff, eslint and `tsc --noEmit` clean. Scanner, API, E2E and axe all green. No new `xfail` without a linked bug ID. No `.only`. No SUT directory changes (`git diff` guard). New spec behaviour ships with a test |
| **Release gate** | release candidate tag | PR gate, **plus**: zero open S1/S2 bugs (all `strict` xfails for S1/S2 removed). Flaky rate < 1 %. axe has zero critical/serious violations. Manual exploratory session on new features. Go/No-Go memo signed off |

Status for `rc-2.4.0`: **the release gate fails.** 18 open defects, including 4 S1 and 6 S2. See `RELEASE_RECOMMENDATION.md`.
