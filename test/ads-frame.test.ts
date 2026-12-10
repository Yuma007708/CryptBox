import { SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';

describe('広告 iframe ホスト', () => {
  it('ads.mirator-it.com では広告ページを返し、厳格な CSP を付ける', async () => {
    const res = await SELF.fetch('https://ads.mirator-it.com/');
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(res.headers.get('content-security-policy')).toContain('frame-ancestors https://cryptbox.mirator-it.com');
    expect(await res.text()).toContain('広告');
  });

  it('ads ホストでは API に到達できない', async () => {
    const res = await SELF.fetch('https://ads.mirator-it.com/api/config');
    expect(res.status).toBe(404);
    const post = await SELF.fetch('https://ads.mirator-it.com/api/uploads', { method: 'POST' });
    expect(post.status).toBe(405);
  });

  it('本体ホストには影響しない', async () => {
    const res = await SELF.fetch('https://cryptbox.mirator-it.com/api/config');
    expect(res.status).toBe(200);
  });
});
