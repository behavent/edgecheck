import type { DnsProbeResult, DnsWireJson, ResolverId } from '@edgecheck/types';

const ENDPOINTS: Record<ResolverId, string> = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/resolve',
  quad9: 'https://dns.quad9.net/dns-query'
};

export function normalizeDohResponse(
  resolverId: ResolverId,
  query: string,
  payload: DnsWireJson,
  includeRaw = false
): DnsProbeResult {
  const answers = payload.Answer ?? [];
  const ips = answers.filter((a) => a.type === 1).map((a) => a.data);
  const ipv6 = answers.filter((a) => a.type === 28).map((a) => a.data);
  const cnameChain = answers.filter((a) => a.type === 5).map((a) => a.data);
  const ttlCandidates = answers.map((a) => a.TTL).filter((ttl): ttl is number => typeof ttl === 'number');
  return {
    resolverId,
    query,
    status: payload.Status,
    ips,
    ipv6,
    cnameChain,
    ttl: ttlCandidates.length ? Math.min(...ttlCandidates) : undefined,
    raw: includeRaw ? payload : undefined
  };
}

export async function runDohQuery(
  resolverId: ResolverId,
  name: string,
  type: 'A' | 'AAAA' | 'CNAME' = 'A',
  timeoutMs = 2500
): Promise<DnsProbeResult> {
  const url = new URL(ENDPOINTS[resolverId]);
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url.toString(), {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
      cache: 'no-store'
    });
    const json = (await res.json()) as DnsWireJson;
    return normalizeDohResponse(resolverId, name, json);
  } finally {
    clearTimeout(timeout);
  }
}
