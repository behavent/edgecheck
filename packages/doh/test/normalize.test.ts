import { describe, expect, it } from 'vitest';
import fixture from './fixtures/cloudflare-a.json';
import { normalizeDohResponse } from '../src/index';

describe('normalizeDohResponse', () => {
  it('normalizes A, AAAA, cname and ttl', () => {
    const payload = {
      ...fixture,
      Answer: [...(fixture.Answer ?? []), { name: 'a.canary.example.com', type: 28, TTL: 120, data: '2001:db8::7' }]
    };
    const result = normalizeDohResponse('cloudflare', 'a.canary.example.com', payload, true);
    expect(result.ips).toEqual(['198.51.100.7']);
    expect(result.ipv6).toEqual(['2001:db8::7']);
    expect(result.cnameChain).toEqual(['edge.alias.example']);
    expect(result.ttl).toBe(120);
    expect(result.status).toBe(0);
    expect(result.raw).toBeDefined();
  });
});
