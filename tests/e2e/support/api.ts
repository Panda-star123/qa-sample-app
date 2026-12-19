import { expect, request, type APIRequestContext } from '@playwright/test';

import type { Persona } from './personas';

export const API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:8000';

export interface Scan {
  id: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  started_at: string;
  finished_at: string | null;
  account_ids: string[];
  counts: Record<'PASS' | 'FAIL' | 'CANNOT_SCAN', number>;
  score: number | null;
  account_scores: Record<string, number | null>;
}

/** Thin black-box API client used only to seed and verify state around UI tests. */
export class ApiClient {
  private constructor(private readonly ctx: APIRequestContext) {}

  static async as(persona: Persona): Promise<ApiClient> {
    const ctx = await request.newContext({
      baseURL: API_BASE_URL,
      extraHTTPHeaders: { 'X-API-Key': persona.apiKey },
    });
    return new ApiClient(ctx);
  }

  async dispose(): Promise<void> {
    await this.ctx.dispose();
  }

  async listScans(): Promise<Scan[]> {
    const res = await this.ctx.get('/api/scans', { params: { page_size: 100 } });
    expect(res.ok()).toBeTruthy();
    return ((await res.json()) as { items: Scan[] }).items;
  }

  async getScanStatus(id: string): Promise<number> {
    return (await this.ctx.get(`/api/scans/${id}`)).status();
  }

  async waitForIdle(): Promise<void> {
    await expect
      .poll(async () => (await this.listScans()).some((s) => s.status === 'RUNNING'), {
        timeout: 30_000,
        intervals: [250],
      })
      .toBe(false);
  }

  /** Start a scan and wait until it leaves RUNNING. Retries on 409 in case BUG-08 is fixed. */
  async createCompletedScan(body: Record<string, unknown> = {}): Promise<Scan> {
    await this.waitForIdle();
    const res = await this.ctx.post('/api/scans', { data: body });
    expect(res.status(), await res.text()).toBe(202);
    const { id } = (await res.json()) as Scan;
    let scan: Scan | undefined;
    await expect
      .poll(
        async () => {
          scan = (await (await this.ctx.get(`/api/scans/${id}`)).json()) as Scan;
          return scan.status;
        },
        { timeout: 30_000, intervals: [250] },
      )
      .not.toBe('RUNNING');
    return scan as Scan;
  }

  /** Upload an arbitrary snapshot (crafted fixtures for XSS/CSV tests) and scan it. */
  async scanUploadedSnapshot(snapshot: unknown): Promise<Scan> {
    const presign = await this.ctx.post('/api/uploads/presign', {
      data: { filename: 'e2e-fixture.json', content_type: 'application/json' },
    });
    expect(presign.status()).toBe(201);
    const { upload_id, upload_url } = (await presign.json()) as { upload_id: string; upload_url: string };
    const put = await this.ctx.put(upload_url, {
      data: JSON.stringify(snapshot),
      headers: { 'Content-Type': 'application/json' },
    });
    expect(put.status()).toBe(200);
    return this.createCompletedScan({ upload_id });
  }
}
