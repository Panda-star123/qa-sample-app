# Mini Gauntlet — QA Suite

An automated QA suite, test strategy and defect triage for the Mini Gauntlet `rc-2.4.0` staging build (FastAPI + SQLite + check engine + React dashboard). The SUT itself (`backend/`, `frontend/`, `data/`, `docker-compose.yml`) is **unchanged** from upstream, and CI enforces this with a `git diff` guard. The original SUT README is in [`docs/SUT_README.md`](docs/SUT_README.md).

**Green CI run on the final commit:** _<add the link to the Actions run here after pushing>_

| Deliverable | Location |
|---|---|
| Test plan | [`TEST_PLAN.md`](TEST_PLAN.md) |
| Bug reports (18) | [`BUG_REPORTS.md`](BUG_REPORTS.md) |
| Go/No-Go memo | [`RELEASE_RECOMMENDATION.md`](RELEASE_RECOMMENDATION.md) — **No-Go** |
| Scanner, moto, schema and property tests | [`tests/scanner/`](tests/scanner) |
| API, security and SQL tests | [`tests/api/`](tests/api) |
| E2E and accessibility tests | [`tests/e2e/`](tests/e2e) |
| CI | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |

## Results at a glance

| Suite | Tests | Pass | Known-bug (`xfail` / `test.fail`) |
|---|---|---|---|
| Scanner (`pytest tests/scanner`) | 173 | 161 | 12 |
| API / security / SQL (`pytest tests/api`) | 146 | 121 | 25 |
| E2E + axe (`npx playwright test`) | 53 | 45 | 8 |

Every known-bug test is `strict`: once the bug is fixed, the test reports "unexpectedly passed", CI goes red, and the marker has to be removed. Assertions describe the spec, never the current behaviour.

## Layout

```
tests/
  expected_results.py      hand-derived oracle for the acme/globex inventories (shared by all suites)
  schemas/                 JSON Schemas: inventory snapshot + API responses
  scanner/                 only suite that imports the SUT (app.checks, app.aws_collector)
    test_checks.py         parametrised PASS/FAIL/CANNOT_SCAN cases for all 7 checks
    test_engine.py         scoring (half-up, N/A), errors, missing collections, malformed isolation, 4-worker concurrency
    test_inventory.py      per-resource verification of acme_inventory.json / globex_inventory.json
    test_aws_collector_moto.py  @mock_aws tests of aws_collector.py (S3 PAB, SG v4/v6/ranges, IAM age, AccessDenied)
    test_schema.py         jsonschema validation (positive + negative)
    test_properties.py     Hypothesis fuzzing (stretch goal)
  api/                     black-box over HTTP (API_BASE_URL) + read-only SQLite (DB_PATH)
    test_auth.py           API key, login + TOTP, 401, challenge reuse, TOTP replay, 429, forged bearer
    test_rbac_tenancy.py   viewer 403s, cross-tenant 404 matrix, foreign account 422
    test_uploads.py        presign 422 (types, traversal), signature/expiry 403, 413, 400/422 payloads
    test_scans.py          202/422/409, list order + pagination bounds, summary maths, delete 204/404/409
    test_findings.py       case-insensitive filters, totals, sort order, pagination, CSV full export + formula escaping
    test_sql_integrity.py  DB counts vs API, cascade delete, orphan detection
  e2e/                     Playwright + TypeScript + @axe-core/playwright
    pages/                 Page Objects (SignInPage, ScansPage + dialogs, ScanDetailPage + dialog)
    support/               personas, RFC 6238 TOTP, API seeding client, oracle, fixtures
    specs/                 auth, tenancy-rbac, scans, scan-detail, a11y
  docker-compose.qa.yml    CI-only override: bind-mounts API state so DB_PATH is readable
scripts/flake_summary.py   CI job summary: pass/fail/xfail per suite + flaky E2E list (stretch goal)
```

## Running locally

### 1. Start the SUT
```bash
docker compose up -d --build --wait
# To let the SQL tests read the DB from the host, use the QA override instead:
mkdir -p .qa-state && chmod 777 .qa-state
QA_UID=$(id -u) QA_GID=$(id -g) docker compose -f docker-compose.yml -f tests/docker-compose.qa.yml up -d --build --wait
```
Without Docker, follow `docs/SUT_README.md` ("Running locally without Docker"). In that case `DB_PATH` is whatever you set as `MG_DB_PATH`.

### 2. Python suites
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-test.txt

pytest tests/scanner                                    # no SUT needed
API_BASE_URL=http://localhost:8000 DB_PATH=.qa-state/scans.db pytest tests/api
pytest -m security          # only auth / RBAC / tenancy / upload tests
pytest -m "api and not slow"
```
SQL tests skip cleanly when `DB_PATH` is unset or unreadable.

### 3. E2E + axe
```bash
cd tests/e2e
npm ci
npx playwright install --with-deps chromium
WEB_BASE_URL=http://localhost:3000 API_BASE_URL=http://localhost:8000 npx playwright test
npx playwright test --grep @a11y        # accessibility only
npx playwright show-report reports/html
# Optional: use a locally installed Chrome instead of the downloaded one:
PW_EXECUTABLE_PATH=/usr/bin/google-chrome npx playwright test
```

### 4. Lint and typecheck
```bash
ruff check tests scripts && ruff format --check tests scripts
(cd tests/e2e && npm run lint && npm run typecheck)
(cd frontend && npm ci && npm run typecheck)
```

### Configuration (environment variables)

| Variable | Default | Used by |
|---|---|---|
| `API_BASE_URL` | `http://localhost:8000` | API suite, E2E seeding |
| `WEB_BASE_URL` | `http://localhost:3000` | E2E |
| `DB_PATH` | _(unset → SQL tests skip)_ | SQL tests |
| `MG_<ORG>_<ROLE>_KEY` / `_EMAIL` / `_PASSWORD` / `_TOTP` | the published staging test credentials | all black-box suites, e.g. `MG_ACME_ADMIN_KEY` |
| `SCAN_TIMEOUT_S` | `30` | API scan polling |
| `PW_EXECUTABLE_PATH` | _(Playwright's Chromium)_ | E2E |

No secrets, `.env` files or cloud accounts are used. AWS is mocked with moto, using dummy `testing` credentials that are set inside the tests.

## CI
`.github/workflows/ci.yml` runs on `push` and `pull_request`:
1. **lint:** ruff (check + format), eslint and `tsc --noEmit` for the e2e suite, `tsc --noEmit` for the dashboard.
2. **test:** a SUT-unchanged guard; scanner + moto tests; `docker compose up --wait` with the QA override; API/security/SQL tests; Playwright E2E + axe (1 retry, flaky tests surfaced in the job summary). JUnit, HTML, JSON reports, SUT logs, traces, screenshots and videos are uploaded as artifacts.

## Assumptions
- **Oracle.** Expected results in `tests/expected_results.py` were derived by hand from the spec. For example, `deploy-bot` is exactly 90 days old, so it PASSes. GCP-GCS-01 and GCS-02 each emit one finding per bucket, so `acme-gcp-platform` has 8 findings and scores 62.5.
- **`errors` entries** emit one CANNOT_SCAN finding *per check* that reads the collection.
- **AZ-NSG-01 "list"** is taken to include a JSON array of ports as well as a comma-separated string (BUG-04, flagged as an assumption).
- **Viewer Delete in the UI:** the spec only requires New scan to be disabled for viewers. The UI test for Delete belongs with BUG-06, because the API must return 403.
- **Rate limit:** 5 failed MFA attempts per user per 60 s, then 429. That is the observed threshold; the spec does not give a number.
- **409 scope:** the 409 rule is per account (any overlap with a RUNNING scan), not per org.
- E2E runs serially (`workers: 1`) against one shared SUT, so that list-order assertions stay deterministic.

## Time per part
_Fill in your own figures before submitting._

| Part | Time |
|---|---|
| Reading spec + SUT, deriving the oracle | |
| Scanner + moto + schema tests | |
| API / security / SQL tests | |
| E2E + axe | |
| Bug triage + docs | |
| CI | |

## AI usage
_Edit this section so it describes accurately how you used AI._

An AI coding assistant (Claude) was used to speed up scaffolding and drafting:
- Reading the SUT and proposing candidate defects. Every defect was then confirmed against the running build before it was filed.
- Generating test skeletons, Page Objects, the CI workflow and first drafts of the Markdown documents.

All oracle values, the bug severities and the release decision were reviewed by me, and I can walk through and modify every test live.
