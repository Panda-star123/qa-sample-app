# Release Recommendation — Mini Gauntlet `rc-2.4.0`

**Decision: NO-GO.**

**Summary.** The automated suite ran against `rc-2.4.0`: 173 scanner, 146 API and 53 E2E/axe tests. It found **18 defects**, all reproducible and each linked to a failing regression test (see `BUG_REPORTS.md`). Four are S1. Together they break the product's three core promises: correct security verdicts, tenant isolation, and safe handling of untrusted data.

**Release blockers (S1)**
| Bug | Why it blocks |
|---|---|
| BUG-05 Cross-tenant CSV export | Any authenticated user in any org can download another org's full findings by scan ID. This is a direct breach of multi-tenancy. |
| BUG-16 Stored XSS in Finding details | Cloud inventory text runs as script in an admin's browser and can read the bearer token from `sessionStorage`. The shipped data already triggers `alert('xss-probe')`. |
| BUG-01 IPv6 `::/0` ignored by AWS-EC2-01 | SSH open to the whole IPv6 internet is reported as PASS. A posture tool that misses an exposure causes harm. |
| BUG-15 Delete dialog Cancel deletes | The "safe" button permanently destroys evidence. Escape works, so users will not suspect the button. |

**Also required before release (S2):** BUG-03 (resources silently dropped from scans, score inflated), BUG-06 (viewers can delete), BUG-07 (TOTP replay), BUG-11 (no cascade delete: orphaned findings persist), BUG-12 (path-traversal filenames reach DB and URL), BUG-17 (previous tenant's scans shown after re-login).

**Why the headline numbers look fine.** The Acme scan score is 58.3, which matches the spec. That is a coincidence: BUG-01 removes one FAIL and BUG-02 adds one. Only per-resource and per-severity assertions reveal the problem (CRITICAL 4 vs 5, MEDIUM 2 vs 1). Sign-off should never rest on totals alone.

**What is working (evidence-backed):** API-key and password+MFA sign-in, 401 and 429 handling, viewer 403 on presign/upload/scan, cross-tenant 404 on scan/findings/delete, 422 validation of account IDs, scoring with half-up rounding and N/A, sort order, CSV formula escaping and full-export behaviour, signature and expiry checks on uploads, concurrent account scanning, live polling, timezone rendering, Escape-to-close, and axe-clean sign-in, scans and dialogs.

**Path to GO**
1. Fix the 4 S1 and 6 S2 bugs listed above. Most are one-line fixes with an identified root cause: `require_admin`, `get_scan(..., org_id)`, `PRAGMA foreign_keys = ON`, the IPv6 CIDR tuple, per-item `try`, text rendering instead of `innerHTML`, `onClose` on Cancel, a cache reset on sign-out.
2. Remove the matching `xfail` / `test.fail` markers. The strict markers make CI fail until this is done, which proves each fix.
3. Re-run the full CI pipeline. Require green, plus a short exploratory pass on delete, uploads and tenant switching.
4. S3/S4 issues (BUG-02, 04, 08, 09, 10, 13, 14, 18) may ship with a known-issues note if the product owner accepts them. BUG-09 and BUG-18 are user-visible, so I recommend fixing them in the same patch.

Re-assessment is estimated at about 1 hour of CI and exploratory time once the fixes land.
