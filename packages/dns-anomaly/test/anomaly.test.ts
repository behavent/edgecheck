import { describe, expect, it } from 'vitest';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '../src/index';

describe('dns anomaly checks', () => {
  it('detects nxdomain hijack when random host resolves', () => {
    const result = detectNxDomainHijack([
      { resolverId: 'cloudflare', query: 'x.canary', type: 'A', status: 0, ips: ['1.1.1.1'], cnameChain: [] }
    ], 'x.canary');
    expect(result.suspiciousResolvers).toEqual(['cloudflare']);
    expect(result.finding?.level).toBe('high');
  });

  it('finds canary mismatches', () => {
    const outcome = evaluateCanaryExpectations(
      [{ name: 'a.canary', expectedA: ['198.51.100.1'] }],
      [{ resolverId: 'google', query: 'a.canary', type: 'A', status: 0, ips: ['198.51.100.9'], cnameChain: [] }]
    );
    expect(outcome.mismatches).toContain('a.canary:A');
    expect(outcome.findings).toHaveLength(1);
  });
});
