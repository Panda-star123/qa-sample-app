/** Expected acme results, hand-derived from the spec (mirrors tests/expected_results.py). */
export const ACME = {
  accounts: ['445566778899', '998877665544', '3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21', 'acme-gcp-platform'],
  counts: { PASS: 14, FAIL: 10, CANNOT_SCAN: 2 },
  total: 26,
  score: '58.3',
  failBySeverity: { CRITICAL: 5, HIGH: 3, MEDIUM: 1, LOW: 1 },
  accountScores: {
    '445566778899': '50.0',
    '998877665544': '100.0',
    '3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21': '66.7',
    'acme-gcp-platform': '62.5',
  } as Record<string, string>,
  xssResource: 'fw-vendor-rdp',
  xssPayload: "<img src=x onerror=alert('xss-probe')> vendor temp rule",
};

export const SANDBOX_ACCOUNT = '998877665544';
