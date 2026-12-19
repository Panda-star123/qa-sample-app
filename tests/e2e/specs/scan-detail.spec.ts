import { readFile } from 'node:fs/promises';

import { ACME } from '../support/oracle';
import { ACME_ADMIN, expect, test } from '../support/fixtures';

test.describe('Scan detail @detail', () => {
  test.beforeEach(async ({ signIn }) => {
    await signIn.as(ACME_ADMIN);
  });

  test('summary cards and per-account scores match the oracle', async ({ detail, acmeScan }) => {
    await detail.goto(acmeScan.id);
    await expect(detail.title).toBeVisible();
    await expect(detail.score).toHaveText(ACME.score);
    for (const [status, n] of Object.entries(ACME.counts)) {
      await expect(detail.statusCount(status as 'PASS')).toHaveText(String(n));
    }
    await expect(detail.accountRows).toHaveCount(4);
    for (const [id, score] of Object.entries(ACME.accountScores)) {
      await expect(detail.accountScore(id)).toHaveText(score);
    }
  });

  test('BUG-01/02: FAIL-by-severity card matches the spec', async ({ detail, acmeScan }) => {
    test.fail(true, 'BUG-01/BUG-02: CRITICAL shows 4 (expected 5), MEDIUM shows 2 (expected 1)');
    await detail.goto(acmeScan.id);
    for (const [sev, n] of Object.entries(ACME.failBySeverity)) {
      await expect(detail.failCount(sev as 'LOW')).toHaveText(String(n), { timeout: 3_000 });
    }
  });

  test('findings are paginated 25 per page', async ({ page, detail, acmeScan }) => {
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    await expect(detail.findingRows).toHaveCount(25);
    await expect(detail.range).toHaveText(`Showing 1–25 of ${ACME.total}`);
    await expect(detail.previous).toBeDisabled();
    await detail.next.click();
    await expect(page).toHaveURL(/page=2/);
    await expect(detail.findingRows).toHaveCount(1);
    await expect(detail.range).toHaveText(`Showing 26–26 of ${ACME.total}`);
    await expect(detail.next).toBeDisabled();
  });

  test('first rows follow FAIL > CANNOT_SCAN > PASS, CRITICAL first', async ({ detail, acmeScan }) => {
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    const statuses = await detail.findingRows.locator('td:nth-child(1)').allInnerTexts();
    const rank = { FAIL: 0, CANNOT_SCAN: 1, PASS: 2 } as Record<string, number>;
    const ranks = statuses.map((s) => rank[s.trim()]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
    await expect(detail.findingRows.first().locator('td').nth(1)).toHaveText('CRITICAL');
  });

  test('status / severity / provider / account filters narrow the table and reset page', async ({
    page,
    detail,
    acmeScan,
  }) => {
    await detail.goto(acmeScan.id, '?page=2');
    await detail.waitForFindings();
    await detail.setFilter('status', 'FAIL');
    await expect(page).not.toHaveURL(/page=2/);
    await expect(detail.findingRows).toHaveCount(ACME.counts.FAIL);
    await detail.setFilter('provider', 'gcp');
    await expect(detail.findingRows).toHaveCount(3);
    await detail.setFilter('severity', 'LOW');
    await expect(detail.findingRows).toHaveCount(1);
    await expect(detail.rowFor('acme-gcp-warehouse')).toBeVisible();
    await detail.setFilter('status', '');
    await detail.setFilter('severity', '');
    await detail.setFilter('provider', '');
    await detail.setFilter('account', '3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21');
    await expect(detail.findingRows).toHaveCount(3);
  });

  test('filters survive reload (URL is the source of truth)', async ({ page, detail, acmeScan }) => {
    await detail.goto(acmeScan.id, '?status=CANNOT_SCAN');
    await detail.waitForFindings();
    await expect(detail.filter('status')).toHaveValue('CANNOT_SCAN');
    await expect(detail.findingRows).toHaveCount(2);
    await page.reload();
    await expect(detail.findingRows).toHaveCount(2);
  });

  test('BUG-09: range text reflects the filtered total', async ({ detail, acmeScan }) => {
    test.fail(true, 'BUG-09: API total ignores filters, so the UI shows "of 26" and enables Next');
    await detail.goto(acmeScan.id, '?status=FAIL');
    await detail.waitForFindings();
    await expect(detail.range).toHaveText(`Showing 1–10 of ${ACME.counts.FAIL}`, { timeout: 3_000 });
    await expect(detail.next).toBeDisabled();
  });

  test('empty filter result shows the empty row', async ({ page, detail, acmeScan }) => {
    await page.route('**/findings?*', (route) =>
      route.fulfill({ json: { items: [], total: 0, page: 1, page_size: 25 } }),
    );
    await detail.goto(acmeScan.id);
    await expect(detail.noMatches).toBeVisible();
    await expect(detail.range).toHaveText('Showing 0 of 0');
  });

  test('CSV export downloads every filtered row, not just the page', async ({ page, detail, acmeScan }) => {
    await detail.goto(acmeScan.id, '?status=PASS');
    await detail.waitForFindings();
    const [download] = await Promise.all([page.waitForEvent('download'), detail.exportCsv.click()]);
    expect(download.suggestedFilename()).toBe(`scan-${acmeScan.id}-findings.csv`);
    const text = await readFile(await download.path(), 'utf8');
    const lines = text.trim().split(/\r?\n/);
    expect(lines[0]).toBe(
      'id,scan_id,check_id,title,provider,account_id,region,resource_id,status,severity,details,resource_description',
    );
    expect(lines).toHaveLength(ACME.counts.PASS + 1);
    expect(lines.slice(1).every((l) => l.includes(',PASS,'))).toBe(true);
  });

  test('CSV export of all findings exceeds one page', async ({ page, detail, acmeScan }) => {
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    const [download] = await Promise.all([page.waitForEvent('download'), detail.exportCsv.click()]);
    const lines = (await readFile(await download.path(), 'utf8')).trim().split(/\r?\n/);
    expect(lines).toHaveLength(ACME.total + 1);
  });

  test('finding details dialog opens, shows fields, closes with Close and Escape', async ({
    page,
    detail,
    acmeScan,
  }) => {
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    await detail.openDetails('acme-audit-logs');
    await expect(detail.findingDialog.field('check_id')).toHaveText('AWS-S3-01');
    await expect(detail.findingDialog.field('status')).toHaveText('FAIL');
    await expect(detail.findingDialog.field('details')).toHaveText('No public access block configured');
    await expect(detail.findingDialog.field('resource_description')).toHaveText('None');
    await detail.findingDialog.close.click();
    await expect(detail.findingDialog.root).toBeHidden();
    await detail.openDetails('acme-audit-logs');
    await page.keyboard.press('Escape');
    await expect(detail.findingDialog.root).toBeHidden();
  });

  test('BUG-16: untrusted resource_description is rendered as text, never HTML', async ({
    page,
    detail,
    acmeScan,
  }) => {
    test.fail(true, 'BUG-16: FindingDetailsDialog uses dangerouslySetInnerHTML (stored XSS)');
    const dialogs: string[] = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.dismiss();
    });
    let xssRequest = false;
    page.on('request', (r) => {
      if (/\/x$/.test(new URL(r.url()).pathname)) xssRequest = true;
    });
    await detail.goto(acmeScan.id, '?provider=gcp&status=FAIL');
    await detail.waitForFindings();
    await detail.openDetails(ACME.xssResource);
    const field = detail.findingDialog.field('resource_description');
    await expect(field.locator('img')).toHaveCount(0);
    await expect(field).toHaveText(ACME.xssPayload);
    expect(dialogs).toEqual([]);
    expect(xssRequest).toBe(false);
  });

  test('untrusted text in the findings table is escaped', async ({ detail, acmeApi }) => {
    const payload = '<b id="injected">bold</b><script>window.__pwned=1</script>';
    const scan = await acmeApi.scanUploadedSnapshot({
      snapshot_taken_at: '2026-11-01T00:00:00Z',
      accounts: [
        {
          provider: 'gcp',
          account_id: 'e2e-xss-project',
          name: 'xss',
          simulated_latency_ms: 0,
          errors: {},
          resources: { gcs_buckets: [{ name: payload, uniform_bucket_level_access: 'yes', iam_bindings: [] }] },
        },
      ],
    });
    await detail.goto(scan.id);
    await detail.waitForFindings();
    await expect(detail.page.locator('#injected')).toHaveCount(0);
    await expect(detail.findingsTable).toContainText('<b id="injected">');
    expect(await detail.page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  });

  test('scan 500 shows alert and Retry recovers', async ({ page, detail, acmeScan }) => {
    let fail = true;
    await page.route(`**/api/scans/${acmeScan.id}`, (route) =>
      fail ? route.fulfill({ status: 500, json: { detail: 'Internal Server Error' } }) : route.continue(),
    );
    await detail.goto(acmeScan.id);
    await expect(detail.alert).toContainText('Internal Server Error');
    fail = false;
    await detail.retry.click();
    await expect(detail.score).toHaveText(ACME.score);
  });

  test('findings 500 shows alert and Retry recovers', async ({ page, detail, acmeScan }) => {
    let fail = true;
    await page.route('**/findings?*', (route) =>
      fail ? route.fulfill({ status: 500, json: { detail: 'Findings backend down' } }) : route.continue(),
    );
    await detail.goto(acmeScan.id);
    await expect(detail.alert).toContainText('Findings backend down');
    fail = false;
    await detail.retry.click();
    await expect(detail.findingRows).toHaveCount(25);
  });

  test('loading state is shown while the scan loads', async ({ page, detail, acmeScan }) => {
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    await page.route(`**/api/scans/${acmeScan.id}`, async (route) => {
      await held;
      await route.continue();
    });
    await detail.goto(acmeScan.id);
    await expect(page.getByText('Loading scan…')).toBeVisible();
    release();
    await expect(detail.score).toBeVisible();
  });

  test('401 on detail page signs out', async ({ page, detail, acmeScan }) => {
    await page.route(`**/api/scans/${acmeScan.id}`, (route) =>
      route.fulfill({ status: 401, json: { detail: 'Token expired' } }),
    );
    await detail.goto(acmeScan.id);
    await expect(page).toHaveURL(/\/signin$/);
    await expect(page.getByRole('status')).toContainText('Please sign in again');
  });

  test('unknown scan id shows not-found page', async ({ page, detail }) => {
    await detail.goto('scn_000000000000');
    await expect(page.getByRole('heading', { name: 'Scan not found' })).toBeVisible();
  });
});
