import { expect, type Locator, type Page } from '@playwright/test';

export class DeleteScanDialog {
  readonly root: Locator;
  readonly cancel: Locator;
  readonly confirm: Locator;

  constructor(page: Page) {
    this.root = page.getByRole('dialog', { name: 'Delete scan?' });
    this.cancel = this.root.getByRole('button', { name: 'Cancel' });
    this.confirm = this.root.getByRole('button', { name: 'Delete' });
  }
}

export class NewScanDialog {
  readonly root: Locator;
  readonly start: Locator;
  readonly cancel: Locator;

  constructor(page: Page) {
    this.root = page.getByRole('dialog', { name: 'New scan' });
    this.start = this.root.getByRole('button', { name: 'Start' });
    this.cancel = this.root.getByRole('button', { name: 'Cancel' });
  }

  account(name: string | RegExp): Locator {
    return this.root.getByRole('checkbox', { name });
  }
}

export class ScansPage {
  readonly heading: Locator;
  readonly newScanButton: Locator;
  readonly table: Locator;
  readonly rows: Locator;
  readonly range: Locator;
  readonly loading: Locator;
  readonly empty: Locator;
  readonly alert: Locator;
  readonly retry: Locator;
  readonly signOut: Locator;
  readonly deleteDialog: DeleteScanDialog;
  readonly newScanDialog: NewScanDialog;

  constructor(readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Scans', level: 1 });
    this.newScanButton = page.getByRole('button', { name: 'New scan' });
    this.table = page.getByRole('table', { name: 'Scans' });
    this.rows = page.getByTestId('scan-row');
    this.range = page.getByTestId('scans-range');
    this.loading = page.getByText('Loading scans…');
    this.empty = page.getByText('No scans yet.');
    this.alert = page.getByRole('alert');
    this.retry = page.getByRole('button', { name: 'Retry' });
    this.signOut = page.getByRole('button', { name: 'Sign out' });
    this.deleteDialog = new DeleteScanDialog(page);
    this.newScanDialog = new NewScanDialog(page);
  }

  async goto(): Promise<void> {
    await this.page.goto('/scans');
    await expect(this.heading).toBeVisible();
  }

  row(scanId: string): Locator {
    return this.page.locator(`[data-testid="scan-row"][data-scan-id="${scanId}"]`);
  }

  cell(scanId: string, column: 'Started' | 'Status' | 'Accounts' | 'Duration' | 'Score'): Locator {
    const index = ['Started', 'Status', 'Accounts', 'Duration', 'Score'].indexOf(column);
    return this.row(scanId).getByRole('cell').nth(index);
  }

  deleteButton(scanId: string): Locator {
    return this.row(scanId).getByRole('button', { name: /^Delete scan started/ });
  }

  async openScan(scanId: string): Promise<void> {
    await this.cell(scanId, 'Started').getByRole('link').click();
    await expect(this.page).toHaveURL(new RegExp(`/scans/${scanId}$`));
  }
}
