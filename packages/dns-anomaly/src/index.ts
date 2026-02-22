import type { CanaryExpectation, DnsProbeResult, Finding, ResolverId } from '@edgecheck/types';

export function detectNxDomainHijack(results: DnsProbeResult[], testDomain: string): { suspiciousResolvers: ResolverId[]; finding?: Finding } {
  const suspiciousResolvers = results
    .filter((r) => r.status !== 3 && (r.ips.length > 0 || r.cnameChain.length > 0))
    .map((r) => r.resolverId);

  if (suspiciousResolvers.length === 0) return { suspiciousResolvers };

  return {
    suspiciousResolvers,
    finding: {
      category: 'dns',
      level: 'high',
      confidence: 0.95,
      reason: 'Random canary subdomain resolved unexpectedly, indicating potential NXDOMAIN hijacking.',
      evidence: { testDomain, suspiciousResolvers },
      recommendedActions: ['Switch DNS resolver or secure network path.', 'Retest on alternate network.']
    }
  };
}

export function evaluateCanaryExpectations(expectations: CanaryExpectation[], results: DnsProbeResult[]): { mismatches: string[]; findings: Finding[] } {
  const mismatches: string[] = [];
  const findings: Finding[] = [];

  for (const item of expectations) {
    const aRecords = results.filter((r) => r.query === item.name && r.type === 'A').flatMap((r) => r.ips);
    const aaaaRecords = results.filter((r) => r.query === item.name && r.type === 'AAAA').flatMap((r) => r.ips);

    if (item.expectedA && !sameSet(item.expectedA, aRecords)) {
      mismatches.push(`${item.name}:A`);
    }
    if (item.expectedAAAA && !sameSet(item.expectedAAAA, aaaaRecords)) {
      mismatches.push(`${item.name}:AAAA`);
    }
  }

  if (mismatches.length > 0) {
    findings.push({
      category: 'dns',
      level: 'medium',
      confidence: 0.8,
      reason: 'Configured canary DNS answers differ from observed responses.',
      evidence: { mismatches },
      recommendedActions: ['Validate authoritative DNS records.', 'Cross-check with independent resolver.']
    });
  }

  return { mismatches, findings };
}

function sameSet(expected: string[], got: string[]): boolean {
  const a = [...new Set(expected)].sort();
  const b = [...new Set(got)].sort();
  return a.length === b.length && a.every((v, idx) => v === b[idx]);
}
