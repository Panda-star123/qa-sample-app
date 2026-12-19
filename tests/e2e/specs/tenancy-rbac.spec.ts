import { ACME_ADMIN, ACME_VIEWER, expect, GLOBEX_ADMIN, test } from '../support/fixtures';

test.describe('Tenant isolation & viewer restrictions @security', () => {
  test('BUG-17: switching tenant never shows the previous tenant\'s scans', async ({
    page,
    signIn,
    scans,
    acmeScan,
    globexApi,
  }) => {
    test.fail(true, 'BUG-17: module-level scans cache survives sign-out and is rendered for the next tenant');
    await globexApi.createCompletedScan();
    await signIn.as(ACME_ADMIN);
    await expect(scans.row(acmeScan.id)).toBeVisible();
    await scans.signOut.click();

    // Hold Globex's first scans response so we can observe what renders before it arrives.
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    await page.route('**/api/scans?*', async (route) => {
      await held;
      await route.continue();
    });
    await signIn.withApiKey(GLOBEX_ADMIN.apiKey);
    await expect(page.getByText('Org Globex · Role:')).toBeVisible();
    try {
      await expect(scans.row(acmeScan.id)).toHaveCount(0, { timeout: 2_000 });
      await expect(scans.rows).toHaveCount(0);
    } finally {
      release();
    }
  });

  test('Globex cannot open an Acme scan by URL', async ({ page, signIn, acmeScan }) => {
    await signIn.as(GLOBEX_ADMIN);
    await page.goto(`/scans/${acmeScan.id}`);
    await expect(page.getByRole('heading', { name: 'Scan not found' })).toBeVisible();
    await expect(page.getByText('445566778899')).toHaveCount(0);
  });

  test('viewer: New scan is disabled', async ({ page, signIn, scans }) => {
    await signIn.as(ACME_VIEWER);
    await expect(page.getByText('Org Acme · Role:')).toContainText('viewer');
    await expect(scans.newScanButton).toBeDisabled();
  });

  test('admin: New scan is enabled', async ({ signIn, scans }) => {
    await signIn.as(ACME_ADMIN);
    await expect(scans.newScanButton).toBeEnabled();
  });

  test('BUG-06: viewer is not offered Delete', async ({ signIn, scans, acmeScan }) => {
    test.fail(true, 'BUG-06: Delete is enabled for viewers, and the API accepts the viewer DELETE');
    await signIn.as(ACME_VIEWER);
    await expect(scans.row(acmeScan.id)).toBeVisible();
    await expect(scans.deleteButton(acmeScan.id)).toBeDisabled();
  });
});
