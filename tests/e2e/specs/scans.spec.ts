import { SANDBOX_ACCOUNT } from '../support/oracle';
import { ACME_ADMIN, expect, test } from '../support/fixtures';

test.describe('Scans list @scans', () => {
  test.describe('local time zone', () => {
    test.use({ timezoneId: 'Asia/Kolkata', locale: 'en-US' });

    test('start time is shown in the browser time zone with duration and score', async ({
      signIn,
      scans,
      acmeScan,
    }) => {
      await signIn.as(ACME_ADMIN);
      const started = new Date(acmeScan.started_at);
      const expected = new Intl.DateTimeFormat('en-US', {
        dateStyle: 'medium',
        timeStyle: 'long',
        timeZone: 'Asia/Kolkata',
      }).format(started);
      await expect(scans.cell(acmeScan.id, 'Started')).toHaveText(expected);
      await expect(scans.cell(acmeScan.id, 'Started')).toContainText('GMT+5:30');
      await expect(scans.cell(acmeScan.id, 'Status')).toHaveText('COMPLETED');
      await expect(scans.cell(acmeScan.id, 'Accounts')).toHaveText('4');
      await expect(scans.cell(acmeScan.id, 'Duration')).toHaveText(/^\d+\.\d s$/);
      await expect(scans.cell(acmeScan.id, 'Score')).toHaveText('58.3');
    });
  });

  test('null score renders N/A', async ({ page, signIn, scans, acmeScan }) => {
    await page.route('**/api/scans?*', async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      body.items = body.items.map((s: { id: string; score: number | null }) =>
        s.id === acmeScan.id ? { ...s, score: null } : s,
      );
      await route.fulfill({ response: res, json: body });
    });
    await signIn.as(ACME_ADMIN);
    await expect(scans.cell(acmeScan.id, 'Score')).toHaveText('N/A');
  });

  test('new scan polls live from RUNNING to COMPLETED without reload', async ({ page, signIn, scans, acmeApi }) => {
    await acmeApi.waitForIdle();
    await signIn.as(ACME_ADMIN);
    let navigations = 0;
    page.on('framenavigated', (f) => {
      if (f === page.mainFrame()) navigations += 1;
    });

    await scans.newScanButton.click();
    await expect(scans.newScanDialog.root).toBeVisible();
    // Narrow the scan to the slowest account so RUNNING is observable (1.2 s simulated latency).
    for (const name of [/acme-aws-prod/, /acme-azure-core/, /acme-gcp-platform/]) {
      await scans.newScanDialog.account(name).uncheck();
    }
    const started = page.waitForResponse((r) => r.url().endsWith('/api/scans') && r.request().method() === 'POST');
    await scans.newScanDialog.start.click();
    const scan = await (await started).json();
    expect(scan.account_ids).toEqual([SANDBOX_ACCOUNT]);

    await expect(scans.newScanDialog.root).toBeHidden();
    await expect(scans.cell(scan.id, 'Status')).toHaveText('RUNNING');
    await expect(scans.cell(scan.id, 'Status')).toHaveText('COMPLETED', { timeout: 15_000 });
    await expect(scans.cell(scan.id, 'Score')).toHaveText('100.0');
    expect(navigations).toBe(0);
  });

  test('Start is disabled when no account is selected', async ({ signIn, scans }) => {
    await signIn.as(ACME_ADMIN);
    await scans.newScanButton.click();
    for (const name of [/acme-aws-prod/, /acme-aws-sandbox/, /acme-azure-core/, /acme-gcp-platform/]) {
      await scans.newScanDialog.account(name).uncheck();
    }
    await expect(scans.newScanDialog.start).toBeDisabled();
    await scans.newScanDialog.cancel.click();
    await expect(scans.newScanDialog.root).toBeHidden();
  });

  test('delete dialog: Escape closes without deleting', async ({ page, signIn, scans, acmeApi }) => {
    const scan = await acmeApi.createCompletedScan({ account_ids: [SANDBOX_ACCOUNT] });
    await signIn.as(ACME_ADMIN);
    let deleteCalls = 0;
    page.on('request', (r) => {
      if (r.method() === 'DELETE') deleteCalls += 1;
    });
    await scans.deleteButton(scan.id).click();
    await expect(scans.deleteDialog.root).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(scans.deleteDialog.root).toBeHidden();
    await expect(scans.row(scan.id)).toBeVisible();
    expect(deleteCalls).toBe(0);
    expect(await acmeApi.getScanStatus(scan.id)).toBe(200);
  });

  test('BUG-15: delete dialog Cancel never deletes', async ({ page, signIn, scans, acmeApi }) => {
    test.fail(true, 'BUG-15: the Cancel button calls confirmDelete()');
    const scan = await acmeApi.createCompletedScan({ account_ids: [SANDBOX_ACCOUNT] });
    await signIn.as(ACME_ADMIN);
    let deleteCalls = 0;
    page.on('request', (r) => {
      if (r.method() === 'DELETE') deleteCalls += 1;
    });
    await scans.deleteButton(scan.id).click();
    await scans.deleteDialog.cancel.click();
    await expect(scans.deleteDialog.root).toBeHidden();
    expect(deleteCalls).toBe(0);
    expect(await acmeApi.getScanStatus(scan.id)).toBe(200);
  });

  test('delete dialog: Delete removes the scan', async ({ signIn, scans, acmeApi }) => {
    const scan = await acmeApi.createCompletedScan({ account_ids: [SANDBOX_ACCOUNT] });
    await signIn.as(ACME_ADMIN);
    await scans.deleteButton(scan.id).click();
    await expect(scans.deleteDialog.root).toContainText('permanently removed');
    await scans.deleteDialog.confirm.click();
    await expect(scans.deleteDialog.root).toBeHidden();
    await expect(scans.row(scan.id)).toHaveCount(0);
    expect(await acmeApi.getScanStatus(scan.id)).toBe(404);
  });

  test('loading, empty, 500 + retry states', async ({ page, signIn, scans }) => {
    await signIn.as(ACME_ADMIN);

    // Loading: hold the response until the indicator has been observed.
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let calls = 0;
    await page.route('**/api/scans?*', async (route) => {
      calls += 1;
      if (calls === 1) {
        await held;
        return route.fulfill({ status: 500, json: { detail: 'Internal Server Error' } });
      }
      return route.fulfill({ json: { items: [], total: 0, page: 1, page_size: 20 } });
    });
    await page.reload();
    await expect(scans.loading).toBeVisible();
    release();

    await expect(scans.alert).toContainText('Internal Server Error');
    await scans.retry.click();
    await expect(scans.empty).toBeVisible();
    await expect(scans.alert).toBeHidden();
  });

  test('pagination of the scans list', async ({ page, signIn, scans }) => {
    const items = Array.from({ length: 20 }, (_, i) => ({
      id: `scn_${String(i).padStart(12, '0')}`,
      status: 'COMPLETED',
      started_at: `2026-12-01T00:00:${String(59 - i).padStart(2, '0')}.000Z`,
      finished_at: `2026-12-01T00:01:00.000Z`,
      account_ids: ['a'],
      counts: { PASS: 1, FAIL: 0, CANNOT_SCAN: 0 },
      fail_by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      score: 100,
      account_scores: { a: 100 },
    }));
    await page.route('**/api/scans?*', (route) => {
      const p = Number(new URL(route.request().url()).searchParams.get('page'));
      return route.fulfill({
        json: { items: p === 1 ? items : items.slice(0, 3), total: 23, page: p, page_size: 20 },
      });
    });
    await signIn.as(ACME_ADMIN);
    await expect(scans.range).toHaveText('Showing 1–20 of 23');
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(page).toHaveURL(/page=2/);
    await expect(scans.range).toHaveText('Showing 21–23 of 23');
    await expect(page.getByRole('button', { name: 'Next' })).toBeDisabled();
  });
});
