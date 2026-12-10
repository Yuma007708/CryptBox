import { describe, expect, it } from 'vitest';
import { adFrameUrl, adsEnabled, maxExpiryHours, maxFileSize, type Env } from '../../src/env.js';

/**
 * `MAX_FILE_SIZE` / `MAX_EXPIRY_HOURS` はセルフホスト者が環境変数で変える想定。
 * Workers 結合テストの `cloudflare:test` 環境は vitest.config.ts の bindings に固定されるため、
 * 「値を上げたら通る」というアクセサ自体の振る舞いはここで直接検証する。
 */
function mockEnv(overrides: Partial<Env>): Env {
  return { DB: {}, BUCKET: {}, ASSETS: {}, GRANT_SECRET: 'x', ...overrides } as unknown as Env;
}

describe('maxFileSize', () => {
  it('MAX_FILE_SIZE が未設定なら既定値 5 GiB を返す', () => {
    expect(maxFileSize(mockEnv({}))).toBe(5 * 1024 * 1024 * 1024);
  });

  it('MAX_FILE_SIZE を設定するとその値を返す（引き上げ可能）', () => {
    const raised = 100 * 1024 * 1024 * 1024;
    expect(maxFileSize(mockEnv({ MAX_FILE_SIZE: String(raised) }))).toBe(raised);
  });

  it('不正な値（0 以下・非数値）は既定値にフォールバックする', () => {
    expect(maxFileSize(mockEnv({ MAX_FILE_SIZE: '0' }))).toBe(5 * 1024 * 1024 * 1024);
    expect(maxFileSize(mockEnv({ MAX_FILE_SIZE: 'not-a-number' }))).toBe(5 * 1024 * 1024 * 1024);
  });
});

describe('maxExpiryHours', () => {
  it('MAX_EXPIRY_HOURS が未設定なら既定値 168 時間 (7 日) を返す', () => {
    expect(maxExpiryHours(mockEnv({}))).toBe(168);
  });

  it('MAX_EXPIRY_HOURS を設定するとその値を返す（引き上げ可能）', () => {
    expect(maxExpiryHours(mockEnv({ MAX_EXPIRY_HOURS: '720' }))).toBe(720);
  });

  it('不正な値（0 以下・非数値）は既定値にフォールバックする', () => {
    expect(maxExpiryHours(mockEnv({ MAX_EXPIRY_HOURS: '0' }))).toBe(168);
    expect(maxExpiryHours(mockEnv({ MAX_EXPIRY_HOURS: 'nope' }))).toBe(168);
  });
});

describe('adsEnabled', () => {
  it('ADS_ENABLED が "1" のときだけ true を返す（未設定・その他の値は無効）', () => {
    expect(adsEnabled(mockEnv({}))).toBe(false);
    expect(adsEnabled(mockEnv({ ADS_ENABLED: '0' }))).toBe(false);
    expect(adsEnabled(mockEnv({ ADS_ENABLED: 'true' }))).toBe(false);
    expect(adsEnabled(mockEnv({ ADS_ENABLED: '1' }))).toBe(true);
  });
});

describe('adFrameUrl', () => {
  const on = { ADS_ENABLED: '1' };
  it('広告オリジン配下の https URL だけを返す（クエリとフラグメントは除去）', () => {
    expect(adFrameUrl(mockEnv({ ...on, AD_FRAME_URL: 'https://ads.mirator-it.com/' }))).toBe(
      'https://ads.mirator-it.com/',
    );
    expect(
      adFrameUrl(mockEnv({ ...on, AD_FRAME_URL: 'https://ads.mirator-it.com/a.html?x=1#key' })),
    ).toBe('https://ads.mirator-it.com/a.html');
  });
  it('無効・未設定・他オリジン・http・不正値は null', () => {
    expect(adFrameUrl(mockEnv({ AD_FRAME_URL: 'https://ads.mirator-it.com/' }))).toBeNull();
    expect(adFrameUrl(mockEnv({ ADS_ENABLED: '0', AD_FRAME_URL: 'https://ads.mirator-it.com/' }))).toBeNull();
    expect(adFrameUrl(mockEnv(on))).toBeNull();
    for (const bad of [
      'https://evil.example/',
      'http://ads.mirator-it.com/',
      'https://ads.mirator-it.com.evil.example/',
      'https://user@ads.mirator-it.com@evil.example/',
      'not a url',
    ]) {
      expect(adFrameUrl(mockEnv({ ...on, AD_FRAME_URL: bad }))).toBeNull();
    }
  });
});
