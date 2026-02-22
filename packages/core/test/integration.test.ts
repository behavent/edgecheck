import { describe, expect, it } from 'vitest';

describe('optional integration', () => {
  it('validates diag header', async () => {
    if (process.env.EDGECHK_INTEGRATION !== '1') return;
    const res = await fetch('https://diag.behavent.io/v1/ping?nonce=test', { method: 'GET' });
    expect(res.headers.get('x-edgecheck-diag')).toBe('v1');
  });
});
