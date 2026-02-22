import { describe, expect, it } from 'vitest';
import { aggregateSeverity } from '../src/index';

describe('aggregateSeverity', () => {
  it('returns info with no findings', () => {
    expect(aggregateSeverity([])).toBe('info');
  });
  it('returns medium for medium-confidence medium finding', () => {
    expect(
      aggregateSeverity([{ category: 'dns', level: 'medium', confidence: 0.8, reason: 'x', recommendedActions: [] }])
    ).toBe('medium');
  });
});
