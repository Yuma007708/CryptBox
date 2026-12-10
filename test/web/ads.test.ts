import { beforeEach, describe, expect, it, vi } from 'vitest';

const getServerConfig = vi.fn();
vi.mock('../../web/src/server-config.js', () => ({ getServerConfig }));

async function mount(): Promise<HTMLElement> {
  const { adSlot } = await import('../../web/src/ads.js');
  const root = document.createElement('div');
  root.append(adSlot('receive-top'));
  await new Promise((resolve) => setTimeout(resolve, 0));
  return root;
}

describe('広告枠', () => {
  beforeEach(() => {
    getServerConfig.mockReset();
    location.hash = '#secret-key';
  });

  it('無効なら何も描画しない', async () => {
    getServerConfig.mockResolvedValue({ adsEnabled: false });
    expect((await mount()).querySelector('.ad-slot')).toBeNull();
  });

  it('URL なしならダミー枠', async () => {
    getServerConfig.mockResolvedValue({ adsEnabled: true, adsFrameUrl: null });
    const root = await mount();
    expect(root.querySelector('.ad-slot')).not.toBeNull();
    expect(root.querySelector('iframe')).toBeNull();
  });

  it('URL ありなら sandbox 付き iframe。allow-same-origin と復号鍵は渡さない', async () => {
    getServerConfig.mockResolvedValue({ adsEnabled: true, adsFrameUrl: 'https://ads.example.com/slot.html' });
    const frame = (await mount()).querySelector('iframe')!;
    const sandbox = frame.getAttribute('sandbox') ?? '';
    expect(sandbox).toContain('allow-scripts');
    expect(sandbox).not.toContain('allow-same-origin');
    expect(frame.getAttribute('referrerpolicy')).toBe('no-referrer');
    expect(frame.src).toBe('https://ads.example.com/slot.html?slot=receive-top');
    expect(frame.src).not.toContain('secret-key');
  });
});
