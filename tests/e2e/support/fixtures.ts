import { test as base, expect } from '@playwright/test';

import { ScanDetailPage } from '../pages/ScanDetailPage';
import { ScansPage } from '../pages/ScansPage';
import { SignInPage } from '../pages/SignInPage';
import { ApiClient, type Scan } from './api';
import { ACME_ADMIN, ACME_VIEWER, GLOBEX_ADMIN } from './personas';

interface Fixtures {
  signIn: SignInPage;
  scans: ScansPage;
  detail: ScanDetailPage;
  acmeApi: ApiClient;
  globexApi: ApiClient;
}

interface WorkerFixtures {
  acmeScan: Scan;
}

export const test = base.extend<Fixtures, WorkerFixtures>({
  signIn: async ({ page }, use) => use(new SignInPage(page)),
  scans: async ({ page }, use) => use(new ScansPage(page)),
  detail: async ({ page }, use) => use(new ScanDetailPage(page)),
  acmeApi: async ({}, use) => {
    const api = await ApiClient.as(ACME_ADMIN);
    await use(api);
    await api.dispose();
  },
  globexApi: async ({}, use) => {
    const api = await ApiClient.as(GLOBEX_ADMIN);
    await use(api);
    await api.dispose();
  },
  // One completed full acme scan shared (read-only) by a worker's tests.
  acmeScan: [
    async ({}, use) => {
      const api = await ApiClient.as(ACME_ADMIN);
      const scan = await api.createCompletedScan();
      expect(scan.status).toBe('COMPLETED');
      await use(scan);
      await api.dispose();
    },
    { scope: 'worker' },
  ],
});

export { expect, ACME_ADMIN, ACME_VIEWER, GLOBEX_ADMIN };
