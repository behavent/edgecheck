import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { buildDiagCanonicalString, verifyDiagSignature } from '../src/index';

describe('diag signing', () => {
  it('builds canonical string with method and variant', () => {
    const canonical = buildDiagCanonicalString({
      nonce: 'n1',
      ts: '2026-01-01T00:00:00.000Z',
      path: '/v1/ping',
      host: 'diag.example',
      method: 'POST',
      variant: 'b'
    });
    expect(canonical).toContain('method=POST');
    expect(canonical).toContain('variant=b');
  });

  it('verifies variant-specific signatures', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const canonicalA = buildDiagCanonicalString({ nonce: 'n1', ts: 't1', path: '/v1/ping', host: 'diag.example', method: 'GET', variant: 'a' });
    const signature = sign(null, Buffer.from(canonicalA), privateKey).toString('base64');
    const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');

    await expect(verifyDiagSignature({ verificationKey: spki, canonical: canonicalA, signature })).resolves.toBe(true);
    await expect(
      verifyDiagSignature({
        verificationKey: spki,
        canonical: buildDiagCanonicalString({ nonce: 'n1', ts: 't1', path: '/v1/ping', host: 'diag.example', method: 'POST', variant: 'b' }),
        signature
      })
    ).resolves.toBe(false);
  });
});
