import type { Finding } from '@edgecheck/types';

export type ServiceHint = {
  header: string;
  service: string;
  confidence: number;
  reasonCode: string;
};

const HEADER_SERVICE_MAP: Array<{ header: string; service: string; confidence: number; reasonCode: string }> = [
  { header: 'cf-warp-tag', service: 'Cloudflare WARP', confidence: 0.90, reasonCode: 'HEADER_CF_WARP_TAG' },
  { header: 'x-zscaler-via', service: 'Zscaler', confidence: 0.90, reasonCode: 'HEADER_ZSCALER' },
  { header: 'x-netskope-via', service: 'Netskope', confidence: 0.90, reasonCode: 'HEADER_NETSKOPE' },
  { header: 'cupi', service: 'Cisco Umbrella', confidence: 0.90, reasonCode: 'HEADER_CISCO_UMBRELLA' },
  { header: 'x-bluecoat-via', service: 'Symantec/Broadcom Proxy', confidence: 0.85, reasonCode: 'HEADER_BLUECOAT' },
  { header: 'x-gpcs', service: 'Palo Alto GlobalProtect', confidence: 0.85, reasonCode: 'HEADER_PAN_GPCS' },
  { header: 'x-pan-flow', service: 'Palo Alto GlobalProtect', confidence: 0.80, reasonCode: 'HEADER_PAN_FLOW' },
  { header: 'via', service: 'Generic Proxy', confidence: 0.50, reasonCode: 'HEADER_VIA' },
  { header: 'x-forwarded-for', service: 'Generic Proxy', confidence: 0.40, reasonCode: 'HEADER_XFF' },
  { header: 'x-cache', service: 'CDN/Proxy Cache', confidence: 0.35, reasonCode: 'HEADER_XCACHE' },
];

const KNOWN_MARKER_SET = new Set(HEADER_SERVICE_MAP.map((m) => m.header));

export function analyzeProxyHeaders(headerNames: string[]): {
  markers: string[];
  serviceHints: ServiceHint[];
  finding?: Finding;
} {
  const lower = headerNames.map((h) => h.toLowerCase());
  const markers = lower.filter((h) => KNOWN_MARKER_SET.has(h));
  const serviceHints: ServiceHint[] = markers
    .map((h) => HEADER_SERVICE_MAP.find((m) => m.header === h))
    .filter((m): m is ServiceHint => m !== undefined);

  if (markers.length === 0) return { markers, serviceHints };

  // Sort by confidence descending, pick strongest for the finding
  const strongest = [...serviceHints].sort((a, b) => b.confidence - a.confidence)[0];
  const highConfidence = strongest.confidence >= 0.85;

  return {
    markers,
    serviceHints,
    finding: {
      category: 'proxy',
      level: highConfidence ? 'medium' : 'low',
      confidence: strongest.confidence,
      reason: highConfidence
        ? `${strongest.service} traffic interception detected via request header ('${strongest.header}').`
        : 'Headers suggest traffic traversed intermediary infrastructure (heuristic signal).',
      evidence: { markers, detectedServices: serviceHints.map((h) => h.service) },
      recommendedActions: [
        'Compare with baseline trusted network.',
        'Treat as supporting signal only.'
      ]
    }
  };
}
