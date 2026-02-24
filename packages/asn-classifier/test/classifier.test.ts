import { describe, expect, it } from 'vitest';
import { classifyNetwork, classifyPrivacyRelay } from '../src/index';

describe('asn classifier', () => {
  it('matches asnIn and orgContains case-insensitively', () => {
    const result = classifyNetwork({ asn: 13335, org: 'CloudFlare, Inc.', country: 'us' });
    expect(result.networkType).toBe('hosting');
    expect(result.reasonCodes).toContain('ASN_HOSTING_PROVIDER');
  });

  it('matches orgRegex', () => {
    const result = classifyPrivacyRelay({ org: 'TOR nodes relay', country: 'DE' });
    expect(result.level).toBe('high');
    expect(result.reasonCodes).toContain('PRIVACY_RELAY_TOR_KEYWORD');
  });

  it('uses priority before confidence', () => {
    const result = classifyNetwork({ org: 'Zscaler on AWS backbone' });
    expect(result.networkType).toBe('corporate');
    expect(result.matchedRuleIds[0]).toBe('ZSCALER');
  });

  it('returns deterministic no-match defaults', () => {
    const a = classifyNetwork({ asn: 64512, org: 'Unlisted Org', country: 'US' });
    const b = classifyNetwork({ asn: 64512, org: 'Unlisted Org', country: 'US' });
    expect(a).toEqual(b);
    expect(a.networkType).toBe('unknown');
    expect(a.reasonCodes).toEqual(['NO_MATCH']);
    expect(a.confidence).toBe(0.3);
  });
});
