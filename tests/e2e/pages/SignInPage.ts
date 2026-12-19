import { expect, type Locator, type Page } from '@playwright/test';

import { secondsLeftInStep, totp, type Persona } from '../support/personas';

export class SignInPage {
  readonly heading: Locator;
  readonly apiKeyTab: Locator;
  readonly passwordTab: Locator;
  readonly apiKeyInput: Locator;
  readonly emailInput: Locator;
  readonly passwordInput: Locator;
  readonly mfaInput: Locator;
  readonly alert: Locator;
  readonly notice: Locator;

  constructor(readonly page: Page) {
    this.heading = page.getByRole('heading', { name: 'Sign in' });
    this.apiKeyTab = page.getByRole('tab', { name: 'API key' });
    this.passwordTab = page.getByRole('tab', { name: 'Email & MFA' });
    this.apiKeyInput = page.getByLabel('API key', { exact: true });
    this.emailInput = page.getByLabel('Email');
    this.passwordInput = page.getByLabel('Password');
    this.mfaInput = page.getByLabel('MFA code');
    this.alert = page.getByRole('alert');
    this.notice = page.getByRole('status');
  }

  async goto(): Promise<void> {
    await this.page.goto('/signin');
    await expect(this.heading).toBeVisible();
  }

  async withApiKey(key: string): Promise<void> {
    await this.apiKeyTab.click();
    await this.apiKeyInput.fill(key);
    await this.page.getByRole('button', { name: 'Sign in' }).click();
  }

  async submitPassword(email: string, password: string): Promise<void> {
    await this.passwordTab.click();
    await this.emailInput.fill(email);
    await this.passwordInput.fill(password);
    await this.page.getByRole('button', { name: 'Continue' }).click();
  }

  async submitMfa(code: string): Promise<void> {
    await this.mfaInput.fill(code);
    await this.page.getByRole('button', { name: 'Verify & sign in' }).click();
  }

  async withPasswordAndMfa(persona: Persona): Promise<void> {
    await this.submitPassword(persona.email, persona.password);
    await expect(this.mfaInput).toBeVisible();
    // Never submit in the final 2 s of a step: wait (by polling, not sleeping) for a fresh step.
    await expect.poll(() => secondsLeftInStep() > 2, { timeout: 5_000, intervals: [200] }).toBe(true);
    await this.submitMfa(totp(persona.totpSecret));
  }

  /** Fast path for tests whose subject is not sign-in itself. */
  async as(persona: Persona): Promise<void> {
    await this.goto();
    await this.withApiKey(persona.apiKey);
    await expect(this.page).toHaveURL(/\/scans$/);
  }
}
