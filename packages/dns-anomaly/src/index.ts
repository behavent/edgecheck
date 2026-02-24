import type { CanaryExpectation, DnsProbeResult, Finding, ResolverId } from '@edgecheck/types';

export function detectNxDomainHijack(results: DnsProbeResult[], testDomain: string): { suspiciousResolvers: ResolverId[]; finding?: Finding } {
  const suspiciousResolvers = results
    .filter((r) => r.status !== 3 && (r.ips.length > 0 || r.ipv6.length > 0 || r.cnameChain.length > 0))
    .map((r) => r.resolverId);

  if (suspiciousResolvers.length === 0) return { suspiciousResolvers };

  return {
    suspiciousResolvers,
    finding: {
      category: 'dns',
      level: 'high',
      confidence: 0.97,
      reason: 'Random canary subdomain resolved unexpectedly, indicating potential NXDOMAIN hijacking.',
      evidence: { testDomain, suspiciousResolvers },
      recommendedActions: ['Switch DNS resolver or secure network path.', 'Retest on alternate network.']
    }
  };
}

function normalizeName(value: string): string {
  return value.replace(/\.$/, '').toLowerCase();
}

export function evaluateCanaryExpectations(
  expectations: CanaryExpectation[] | undefined,
  results: DnsProbeResult[]
): { mismatches: string[]; findings: Finding[]; state: 'ok' | 'warning' | 'skipped'; reason?: string } {
  if (!expectations?.length) {
    return { mismatches: [], findings: [], state: 'skipped', reason: 'not configured' };
  }

  const mismatches: string[] = [];
  const findings: Finding[] = [];

  for (const item of expectations) {
    const related = results.filter((r) => r.query === item.name);
    if (related.some((r) => r.status === 3)) {
      return { mismatches: [], findings: [], state: 'skipped', reason: `canary missing: ${item.name}` };
    }
    // Prefer CNAME-based expectations when configured.
    if (item.expectedCNAME && item.expectedCNAME.length > 0) {
      const expected = item.expectedCNAME.map(normalizeName);
      const cnames = related.flatMap((r) => r.cnameChain.map(normalizeName));
      if (!sameSet(expected, cnames)) mismatches.push(`${item.name}:CNAME`);
    } else {
      const aRecords = related.flatMap((r) => r.ips);
      const aaaaRecords = related.flatMap((r) => r.ipv6);
      if (item.expectedA && !sameSet(item.expectedA, aRecords)) mismatches.push(`${item.name}:A`);
      if (item.expectedAAAA && !sameSet(item.expectedAAAA, aaaaRecords)) mismatches.push(`${item.name}:AAAA`);
    }
  }

  if (mismatches.length > 0) {
    findings.push({
      category: 'dns',
      level: 'medium',
      confidence: 0.82,
      reason: 'Configured canary DNS answers differ from observed responses.',
      evidence: { mismatches },
      recommendedActions: ['Validate authoritative DNS records.', 'Cross-check with independent resolver.']
    });
  }

  return { mismatches, findings, state: mismatches.length ? 'warning' : 'ok' };
}

function sameSet(expected: string[], got: string[]): boolean {
  const a = [...new Set(expected)].sort();
  const b = [...new Set(got)].sort();
  return a.length === b.length && a.every((v, idx) => v === b[idx]);
}
