import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';

import { ACME_ADMIN, expect, test } from '../support/fixtures';

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

async function audit(page: Page, include?: string) {
  let builder = new AxeBuilder({ page }).withTags(WCAG);
  if (include) builder = builder.include(include);
  const { violations } = await builder.analyze();
  return violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`);
}

test.describe('Accessibility (axe) @a11y', () => {
  test('/signin – API key form', async ({ page, signIn }) => {
    await signIn.goto();
    expect(await audit(page)).toEqual([]);
  });

  test('/signin – email form with error alert', async ({ page, signIn }) => {
    await signIn.goto();
    await signIn.submitPassword('alice@acme.example', 'wrong');
    await expect(signIn.alert).toBeVisible();
    expect(await audit(page)).toEqual([]);
  });

  test('/scans', async ({ page, signIn, scans, acmeScan }) => {
    await signIn.as(ACME_ADMIN);
    await expect(scans.row(acmeScan.id)).toBeVisible();
    expect(await audit(page)).toEqual([]);
  });

  test('New scan dialog', async ({ page, signIn, scans }) => {
    await signIn.as(ACME_ADMIN);
    await scans.newScanButton.click();
    await expect(scans.newScanDialog.account(/acme-aws-prod/)).toBeVisible();
    expect(await audit(page, 'dialog[open]')).toEqual([]);
  });

  test('Delete dialog', async ({ page, signIn, scans, acmeScan }) => {
    await signIn.as(ACME_ADMIN);
    await scans.deleteButton(acmeScan.id).click();
    await expect(scans.deleteDialog.root).toBeVisible();
    expect(await audit(page, 'dialog[open]')).toEqual([]);
    await page.keyboard.press('Escape');
  });

  test('BUG-18: /scans/:id (filters need accessible names)', async ({ page, signIn, detail, acmeScan }) => {
    test.fail(true, 'BUG-18: filter <select>s have no programmatic label (axe select-name)');
    await signIn.as(ACME_ADMIN);
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    expect(await audit(page)).toEqual([]);
  });

  test('BUG-18: filter dropdowns are reachable by accessible name', async ({ page, signIn, detail, acmeScan }) => {
    test.fail(true, 'BUG-18: getByRole("combobox", { name: "Status" }) finds nothing');
    await signIn.as(ACME_ADMIN);
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    for (const name of ['Status', 'Severity', 'Provider', 'Account']) {
      await expect(page.getByRole('combobox', { name })).toBeVisible({ timeout: 2_000 });
    }
  });

  test('Finding details dialog', async ({ page, signIn, detail, acmeScan }) => {
    await signIn.as(ACME_ADMIN);
    await detail.goto(acmeScan.id);
    await detail.waitForFindings();
    await detail.openDetails('acme-audit-logs');
    expect(await audit(page, 'dialog[open]')).toEqual([]);
  });

  test('dialogs trap focus and return it on close', async ({ page, signIn, scans, acmeScan }) => {
    await signIn.as(ACME_ADMIN);
    const trigger = scans.deleteButton(acmeScan.id);
    await trigger.click();
    await expect(scans.deleteDialog.root).toBeVisible();
    await expect(scans.deleteDialog.root.locator(':focus')).toHaveCount(1);
    await page.keyboard.press('Escape');
    await expect(trigger).toBeFocused();
  });
});
