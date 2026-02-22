import type { Finding } from '@edgecheck/types';

const KNOWN_MARKERS = ['via', 'x-forwarded-for', 'x-bluecoat-via', 'x-cache', 'cf-ray'];

export function analyzeProxyHeaders(headerNames: string[]): { markers: string[]; finding?: Finding } {
  const markers = headerNames.filter((h) => KNOWN_MARKERS.includes(h.toLowerCase()));
  if (markers.length === 0) return { markers };
  return {
    markers,
    finding: {
      category: 'proxy',
      level: 'low',
      confidence: 0.6,
      reason: 'Headers suggest traffic traversed intermediary infrastructure (heuristic signal).',
      evidence: { markers },
      recommendedActions: ['Compare with baseline trusted network.', 'Treat as supporting signal only.']
    }
  };
}
