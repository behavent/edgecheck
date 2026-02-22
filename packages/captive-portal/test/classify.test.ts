import { describe, expect, it } from 'vitest';
import { classifyPortalEvidence } from '../src/index';

describe('classifyPortalEvidence', () => {
  it('flags html portal evidence and redirect signals', () => {
    const findings = classifyPortalEvidence({
      status: 200,
      redirectChainLength: 3,
      finalOrigin: 'https://portal.example',
      contentType: 'text/html',
      headerMarkers: ['location'],
      bodyShape: 'html',
      portalKeywords: ['login']
    });
    expect(findings.some((f) => f.reason.includes('redirect chain'))).toBe(true);
    expect(findings.some((f) => f.level === 'high')).toBe(true);
  });
});
