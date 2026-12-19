import { createHmac } from 'node:crypto';

export interface Persona {
  org: 'org_acme' | 'org_globex';
  orgName: string;
  role: 'admin' | 'viewer';
  apiKey: string;
  email: string;
  password: string;
  totpSecret: string;
}

const env = (name: string, fallback: string) => process.env[name] ?? fallback;

/** Local staging credentials published with the SUT; overridable through env vars in CI. */
export const ACME_ADMIN: Persona = {
  org: 'org_acme',
  orgName: 'Org Acme',
  role: 'admin',
  apiKey: env('MG_ACME_ADMIN_KEY', 'acme-admin-key-01'),
  email: env('MG_ACME_ADMIN_EMAIL', 'alice@acme.example'),
  password: env('MG_ACME_ADMIN_PASSWORD', 'AcmeAdmin!2026'),
  totpSecret: env('MG_ACME_ADMIN_TOTP', 'JBSWY3DPEHPK3PXP'),
};
export const ACME_VIEWER: Persona = {
  org: 'org_acme',
  orgName: 'Org Acme',
  role: 'viewer',
  apiKey: env('MG_ACME_VIEWER_KEY', 'acme-viewer-key-01'),
  email: env('MG_ACME_VIEWER_EMAIL', 'bob@acme.example'),
  password: env('MG_ACME_VIEWER_PASSWORD', 'AcmeViewer!2026'),
  totpSecret: env('MG_ACME_VIEWER_TOTP', 'JBSWY3DPEHPK3PXQ'),
};
export const GLOBEX_ADMIN: Persona = {
  org: 'org_globex',
  orgName: 'Org Globex',
  role: 'admin',
  apiKey: env('MG_GLOBEX_ADMIN_KEY', 'globex-admin-key-01'),
  email: env('MG_GLOBEX_ADMIN_EMAIL', 'carol@globex.example'),
  password: env('MG_GLOBEX_ADMIN_PASSWORD', 'GlobexAdmin!2026'),
  totpSecret: env('MG_GLOBEX_ADMIN_TOTP', 'JBSWY3DPEHPK3PXR'),
};

function base32Decode(input: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of input.replace(/=+$/, '').toUpperCase()) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base32 char ${ch}`);
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

/** RFC 6238 TOTP: SHA-1, 30-second step, 6 digits. */
export function totp(secret: string, nowMs = Date.now()): string {
  const counter = Math.floor(nowMs / 1000 / 30);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, '0');
}

/** Seconds left in the current TOTP step; callers avoid submitting in the last second or two. */
export function secondsLeftInStep(nowMs = Date.now()): number {
  return 30 - ((nowMs / 1000) % 30);
}
