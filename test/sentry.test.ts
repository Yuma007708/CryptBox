import { describe, expect, it } from 'vitest';
import { scrubUrl } from '../src/sentry';

describe('scrubUrl', () => {
  it('共有トークンを URL から消す', () => {
    expect(scrubUrl('https://cryptbox.mirator-it.com/api/files/abc123/info')).toBe(
      'https://cryptbox.mirator-it.com/api/files/:token/info',
    );
    expect(scrubUrl('https://cryptbox.mirator-it.com/api/uploads/xyz/complete')).toBe(
      'https://cryptbox.mirator-it.com/api/uploads/:token/complete',
    );
    expect(scrubUrl('https://cryptbox.mirator-it.com/d/secret-token')).toBe('https://cryptbox.mirator-it.com/d/:token');
  });

  it('クエリとフラグメントも落とす', () => {
    expect(scrubUrl('https://cryptbox.mirator-it.com/d/t?x=1#key')).toBe('https://cryptbox.mirator-it.com/d/:token');
  });
});
