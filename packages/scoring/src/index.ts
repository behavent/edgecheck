import type { Finding, SeverityLevel } from '@edgecheck/types';

const rank: Record<SeverityLevel, number> = { info: 0, low: 1, medium: 2, high: 3 };

export function aggregateSeverity(findings: Finding[]): SeverityLevel {
  if (!findings.length) return 'info';
  const weighted = findings.reduce((sum, f) => sum + rank[f.level] * Math.max(0, Math.min(1, f.confidence)), 0);
  if (weighted >= 2.8) return 'high';
  if (weighted >= 1.6) return 'medium';
  return 'low';
}

export function aggregateConfidence(findings: Finding[]): number {
  if (!findings.length) return 0.35;
  const totalWeight = findings.reduce((sum, f) => sum + rank[f.level], 0) || 1;
  const score = findings.reduce((sum, f) => sum + f.confidence * rank[f.level], 0) / totalWeight;
  return Math.max(0.2, Math.min(0.99, Number(score.toFixed(2))));
}

export function aggregateRecommendedActions(findings: Finding[]): string[] {
  return [...new Set(findings.flatMap((f) => f.recommendedActions))];
}
