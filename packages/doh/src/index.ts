import type { DnsProbeResult, DnsWireJson, ResolverId } from '@edgecheck/types';

const ENDPOINTS: Record<ResolverId, string> = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/resolve',
  quad9: 'https://dns.quad9.net/dns-query'
};

export function normalizeDohResponse(
  resolverId: ResolverId,
  query: string,
  type: 'A' | 'AAAA',
  payload: DnsWireJson,
  includeRaw = false
): DnsProbeResult {
  const answers = payload.Answer ?? [];
  const ips = answers.filter((a) => a.type === (type === 'A' ? 1 : 28)).map((a) => a.data);
  const cnameChain = answers.filter((a) => a.type === 5).map((a) => a.data);
  const ttl = answers.length > 0 ? Math.min(...answers.map((a) => a.TTL ?? Number.MAX_SAFE_INTEGER)) : undefined;
  return {
    resolverId,
    query,
    type,
    status: payload.Status,
    ips,
    cnameChain,
    ttl: Number.isFinite(ttl ?? NaN) ? ttl : undefined,
    raw: includeRaw ? payload : undefined
  };
}

export async function runDohQuery(
  resolverId: ResolverId,
  name: string,
  recordType: 'A' | 'AAAA',
  timeoutMs = 2500
): Promise<DnsProbeResult> {
  const url = new URL(ENDPOINTS[resolverId]);
  if (resolverId === 'google') {
    url.searchParams.set('name', name);
    url.searchParams.set('type', recordType);
  } else {
    url.searchParams.set('name', name);
    url.searchParams.set('type', recordType);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url.toString(), {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
      cache: 'no-store'
    });
    const json = (await res.json()) as DnsWireJson;
    return normalizeDohResponse(resolverId, name, recordType, json);
  } finally {
    clearTimeout(timeout);
  }
}
