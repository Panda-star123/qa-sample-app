import { ACME_ADMIN, ACME_VIEWER, expect, test } from '../support/fixtures';

test.describe('Sign-in journeys @auth', () => {
  test('API key sign-in lands on scans with tenant and role', async ({ page, signIn, scans }) => {
    await signIn.goto();
    await signIn.withApiKey(ACME_ADMIN.apiKey);
    await expect(page).toHaveURL(/\/scans$/);
    await expect(scans.heading).toBeVisible();
    await expect(page.getByText('Org Acme · Role:')).toContainText('admin');
  });

  test('invalid API key shows an alert and stays on /signin', async ({ page, signIn }) => {
    await signIn.goto();
    await signIn.withApiKey('not-a-real-key');
    await expect(signIn.alert).toHaveText('Invalid API key');
    await expect(page).toHaveURL(/\/signin$/);
  });

  test('empty API key is validated client-side', async ({ signIn }) => {
    await signIn.goto();
    await signIn.withApiKey('   ');
    await expect(signIn.alert).toHaveText('Enter your API key');
  });

  test('unreachable API shows an alert', async ({ page, signIn }) => {
    await page.route('**/api/auth/me', (route) => route.abort('connectionrefused'));
    await signIn.goto();
    await signIn.withApiKey(ACME_ADMIN.apiKey);
    await expect(signIn.alert).toContainText("Can't reach the Mini Gauntlet API");
  });

  test('gateway error (502) is reported as unreachable', async ({ page, signIn }) => {
    await page.route('**/api/auth/me', (route) => route.fulfill({ status: 502, body: 'Bad Gateway' }));
    await signIn.goto();
    await signIn.withApiKey(ACME_ADMIN.apiKey);
    await expect(signIn.alert).toContainText("Can't reach the Mini Gauntlet API");
  });

  test('email + password + TOTP sign-in', async ({ page, signIn }) => {
    await signIn.goto();
    await signIn.withPasswordAndMfa(ACME_ADMIN);
    await expect(page).toHaveURL(/\/scans$/);
    await expect(page.getByText('Org Acme · Role:')).toContainText('admin');
  });

  test('wrong password shows alert and no MFA step', async ({ signIn }) => {
    await signIn.goto();
    await signIn.submitPassword(ACME_ADMIN.email, 'wrong-password');
    await expect(signIn.alert).toHaveText('Invalid email or password');
    await expect(signIn.mfaInput).toBeHidden();
  });

  test('wrong MFA code shows alert', async ({ signIn }) => {
    await signIn.goto();
    await signIn.submitPassword(ACME_VIEWER.email, ACME_VIEWER.password);
    await signIn.submitMfa('000000');
    await expect(signIn.alert).toHaveText('Invalid MFA code');
  });

  test('session persists across reload via sessionStorage, not across tabs', async ({ page, context, signIn }) => {
    await signIn.as(ACME_ADMIN);
    const stored = await page.evaluate(() => sessionStorage.getItem('mini-gauntlet.session'));
    expect(stored).toContain('acme-admin-key-01');
    await page.reload();
    await expect(page).toHaveURL(/\/scans$/);

    const other = await context.newPage();
    await other.goto('/scans');
    await expect(other).toHaveURL(/\/signin$/);
  });

  test('deep link redirects to sign-in and back', async ({ page, signIn, acmeScan }) => {
    await page.goto(`/scans/${acmeScan.id}`);
    await expect(page).toHaveURL(/\/signin$/);
    await signIn.withApiKey(ACME_ADMIN.apiKey);
    await expect(page).toHaveURL(new RegExp(`/scans/${acmeScan.id}$`));
  });

  test('sign-out clears stored credentials', async ({ page, signIn, scans }) => {
    await signIn.as(ACME_ADMIN);
    await scans.signOut.click();
    await expect(page).toHaveURL(/\/signin$/);
    expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
    await page.goto('/scans');
    await expect(page).toHaveURL(/\/signin$/);
  });

  test('401 mid-session signs the user out with a notice', async ({ page, signIn, scans }) => {
    await signIn.as(ACME_ADMIN);
    await expect(scans.heading).toBeVisible();
    await expect(scans.loading).toBeHidden();
    await page.route('**/api/scans?*', (route) =>
      route.fulfill({ status: 401, json: { detail: 'Invalid API key' } }),
    );
    await page.reload();
    await expect(page).toHaveURL(/\/signin$/);
    await expect(signIn.notice).toContainText('Please sign in again');
    await expect(scans.table).toBeHidden();
  });
});
