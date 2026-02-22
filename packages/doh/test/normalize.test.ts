import { describe, expect, it } from 'vitest';
import fixture from './fixtures/cloudflare-a.json';
import { normalizeDohResponse } from '../src/index';

describe('normalizeDohResponse', () => {
  it('normalizes ips, cname and ttl', () => {
    const result = normalizeDohResponse('cloudflare', 'a.canary.behavent.io', 'A', fixture, true);
    expect(result.ips).toEqual(['198.51.100.7']);
    expect(result.cnameChain).toEqual(['edge.alias.example']);
    expect(result.ttl).toBe(120);
    expect(result.status).toBe(0);
    expect(result.raw).toBeDefined();
  });
});
