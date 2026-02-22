import type { Finding, SeverityLevel } from '@edgecheck/types';

const rank: Record<SeverityLevel, number> = { info: 0, low: 1, medium: 2, high: 3 };

export function aggregateSeverity(findings: Finding[]): SeverityLevel {
  if (findings.length === 0) return 'info';
  const score = findings.reduce((sum, f) => sum + rank[f.level] * Math.max(0.2, Math.min(1, f.confidence)), 0);
  if (score >= 2.5) return 'high';
  if (score >= 1.3) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

export const scoringRules = [
  'Each finding contributes level_weight * confidence to total score.',
  'level_weight: info=0, low=1, medium=2, high=3.',
  'Overall high if score >= 2.5, medium if >=1.3, low if >0 else info.',
  'Skipped probes do not contribute to score and must not fail reports.'
];
