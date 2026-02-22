import { describe, expect, it } from 'vitest';
import fixture from './fixtures/portal-html.json';
import { classifyPortalEvidence } from '../src/index';

describe('classifyPortalEvidence', () => {
  it('flags html portal evidence', () => {
    const findings = classifyPortalEvidence(fixture);
    expect(findings.some((f) => f.level === 'high')).toBe(true);
  });
});
