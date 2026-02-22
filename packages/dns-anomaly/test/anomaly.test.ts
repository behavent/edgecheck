import { describe, expect, it } from 'vitest';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '../src/index';

describe('dns anomaly checks', () => {
  it('detects nxdomain hijack when random host resolves with AAAA/CNAME', () => {
    const result = detectNxDomainHijack([
      { resolverId: 'cloudflare', query: 'x.canary', status: 0, ips: [], ipv6: ['2001:db8::1'], cnameChain: ['portal.example'] }
    ], 'x.canary');
    expect(result.suspiciousResolvers).toEqual(['cloudflare']);
    expect(result.finding?.level).toBe('high');
  });

  it('marks canary check skipped when expectations missing', () => {
    const outcome = evaluateCanaryExpectations(undefined, []);
    expect(outcome.state).toBe('skipped');
    expect(outcome.reason).toBe('not configured');
  });

  it('marks canary check skipped when canary is NXDOMAIN', () => {
    const outcome = evaluateCanaryExpectations(
      [{ name: 'a.canary', expectedA: ['198.51.100.1'] }],
      [{ resolverId: 'google', query: 'a.canary', status: 3, ips: [], ipv6: [], cnameChain: [] }]
    );
    expect(outcome.state).toBe('skipped');
    expect(outcome.reason).toContain('canary missing');
  });
});
