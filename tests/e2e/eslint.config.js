import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import playwright from 'eslint-plugin-playwright';

export default tseslint.config(
  { ignores: ['node_modules/**', 'reports/**', 'test-results/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    ...playwright.configs['flat/recommended'],
    files: ['specs/**/*.ts'],
    rules: {
      ...playwright.configs['flat/recommended'].rules,
      // The assignment forbids fixed sleeps outright.
      'playwright/no-wait-for-timeout': 'error',
      'playwright/no-networkidle': 'error',
      'playwright/no-force-option': 'error',
      'playwright/expect-expect': ['warn', { assertFunctionNames: ['expect*', 'assert*'] }],
    },
  },
  {
    // Playwright fixtures must destructure their dependencies, even when there are none.
    files: ['support/fixtures.ts'],
    rules: { 'no-empty-pattern': 'off' },
  },
);
