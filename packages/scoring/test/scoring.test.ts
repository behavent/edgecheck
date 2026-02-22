import { describe, expect, it } from 'vitest';
import { aggregateConfidence, aggregateRecommendedActions, aggregateSeverity } from '../src/index';

describe('scoring', () => {
  it('returns info with no findings', () => {
    expect(aggregateSeverity([])).toBe('info');
    expect(aggregateConfidence([])).toBe(0.35);
  });

  it('aggregates severity and confidence', () => {
    const findings = [
      { category: 'dns', level: 'high', confidence: 0.9, reason: 'x', recommendedActions: ['A'] },
      { category: 'portal', level: 'medium', confidence: 0.7, reason: 'y', recommendedActions: ['A', 'B'] }
    ] as const;
    expect(aggregateSeverity(findings as any)).toBe('high');
    expect(aggregateConfidence(findings as any)).toBeGreaterThan(0.7);
    expect(aggregateRecommendedActions(findings as any)).toEqual(['A', 'B']);
  });
});
