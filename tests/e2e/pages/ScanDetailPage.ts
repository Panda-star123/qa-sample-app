import { expect, type Locator, type Page } from '@playwright/test';

export type FilterName = 'status' | 'severity' | 'provider' | 'account';

export class FindingDetailsDialog {
  readonly root: Locator;
  readonly close: Locator;

  constructor(page: Page) {
    this.root = page.getByRole('dialog', { name: 'Finding details' });
    this.close = this.root.getByRole('button', { name: 'Close' });
  }

  field(name: string): Locator {
    return this.root.getByTestId(`finding-${name}`);
  }
}

export class ScanDetailPage {
  readonly title: Locator;
  readonly score: Locator;
  readonly accountRows: Locator;
  readonly findingsTable: Locator;
  readonly findingRows: Locator;
  readonly range: Locator;
  readonly next: Locator;
  readonly previous: Locator;
  readonly exportCsv: Locator;
  readonly alert: Locator;
  readonly retry: Locator;
  readonly noMatches: Locator;
  readonly findingDialog: FindingDetailsDialog;

  constructor(readonly page: Page) {
    this.title = page.getByRole('heading', { level: 1, name: /^Scan started/ });
    this.score = page.getByTestId('scan-score');
    this.accountRows = page.getByTestId('account-score-row');
    this.findingsTable = page.getByRole('table', { name: 'Findings' });
    this.findingRows = page.getByTestId('finding-row');
    this.range = page.getByTestId('range-text');
    this.next = page.getByRole('button', { name: 'Next' });
    this.previous = page.getByRole('button', { name: 'Previous' });
    this.exportCsv = page.getByRole('button', { name: 'Export CSV' });
    this.alert = page.getByRole('alert');
    this.retry = page.getByRole('button', { name: 'Retry' });
    this.noMatches = page.getByText('No findings match these filters.');
    this.findingDialog = new FindingDetailsDialog(page);
  }

  async goto(scanId: string, query = ''): Promise<void> {
    await this.page.goto(`/scans/${scanId}${query}`);
  }

  async waitForFindings(): Promise<void> {
    await expect(this.findingsTable).toBeVisible();
    await expect(this.page.getByText('Loading findings…')).toBeHidden();
  }

  statusCount(status: 'PASS' | 'FAIL' | 'CANNOT_SCAN'): Locator {
    return this.page.getByTestId(`count-${status}`);
  }

  failCount(sev: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'): Locator {
    return this.page.getByTestId(`fail-${sev}`);
  }

  accountScore(accountId: string): Locator {
    return this.page.locator(`[data-testid="account-score-row"][data-account-id="${accountId}"] [data-testid="account-score"]`);
  }

  /**
   * Filter dropdowns are located by test id: they currently have no accessible name (BUG-18),
   * so role/label locators cannot find them. a11y.spec.ts asserts the accessible-name contract separately.
   */
  filter(name: FilterName): Locator {
    return this.page.getByTestId(`filter-${name}`);
  }

  async setFilter(name: FilterName, value: string): Promise<void> {
    await this.filter(name).selectOption(value);
    await expect(this.filter(name)).toHaveValue(value);
    await this.waitForFindings();
  }

  rowFor(resourceId: string): Locator {
    return this.findingRows.filter({ has: this.page.getByRole('cell', { name: resourceId, exact: true }) });
  }

  async openDetails(resourceId: string): Promise<void> {
    await this.rowFor(resourceId).getByRole('button', { name: /^View details of/ }).click();
    await expect(this.findingDialog.root).toBeVisible();
  }
}
