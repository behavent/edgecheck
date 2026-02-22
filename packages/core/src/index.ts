import type {
  CaptivePortalEvidence,
  ConnectivityResult,
  DnsProbeResult,
  EdgeCheckConfig,
  EdgeCheckReport,
  Finding,
  ProbeStatus,
  ProbeTiming,
  ResolverId
} from '@edgecheck/types';
import { runDohQuery } from '@edgecheck/doh';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '@edgecheck/dns-anomaly';
import { classifyPortalEvidence, runDiagFetch } from '@edgecheck/captive-portal';
import { analyzeProxyHeaders } from '@edgecheck/proxy-heuristics';
import { aggregateSeverity } from '@edgecheck/scoring';
export * from '@edgecheck/types';

const DEFAULT_RESOLVERS: ResolverId[] = ['cloudflare', 'google'];
const DEFAULT_CONNECTIVITY_URLS = ['https://example.com', 'https://www.cloudflare.com/cdn-cgi/trace'];

export async function runEdgeCheck(config: EdgeCheckConfig): Promise<EdgeCheckReport> {
  const findings: Finding[] = [];
  const timings: ProbeTiming[] = [];
  const limitations: string[] = [
    'Browser networking APIs are limited; results are heuristic and non-authoritative.',
    'No privileged packet capture or OS-level DNS inspection is performed.'
  ];

  const resolvers = config.dohResolvers?.length ? config.dohResolvers : DEFAULT_RESOLVERS;
  const dohTimeout = config.timeoutsMs?.doh ?? 2500;
  const fetchTimeout = config.timeoutsMs?.fetch ?? 3000;
  const dnsRecords: DnsProbeResult[] = [];

  const t0 = performance.now();
  for (const resolver of resolvers) {
    for (const type of ['A', 'AAAA'] as const) {
      dnsRecords.push(await runDohQuery(resolver, config.canaryDomain, type, dohTimeout));
    }
  }
  timings.push({ probe: 'doh', durationMs: performance.now() - t0 });

  const randomName = `${Math.random().toString(36).slice(2)}.${config.canaryDomain}`;
  const tNx = performance.now();
  const nxResults = await Promise.all(resolvers.map((r) => runDohQuery(r, randomName, 'A', dohTimeout)));
  const nx = detectNxDomainHijack(nxResults, randomName);
  if (nx.finding) findings.push(nx.finding);
  timings.push({ probe: 'nxdomain', durationMs: performance.now() - tNx });

  let canaryState: 'ok' | 'warning' | 'skipped' = 'skipped';
  let canaryMismatches: string[] = [];
  if (config.expectedCanaries?.length) {
    const extra: DnsProbeResult[] = [];
    for (const canary of config.expectedCanaries) {
      for (const r of resolvers) {
        extra.push(await runDohQuery(r, canary.name, 'A', dohTimeout));
        extra.push(await runDohQuery(r, canary.name, 'AAAA', dohTimeout));
      }
    }
    dnsRecords.push(...extra);
    const evald = evaluateCanaryExpectations(config.expectedCanaries, extra);
    canaryMismatches = evald.mismatches;
    findings.push(...evald.findings);
    canaryState = evald.mismatches.length ? 'warning' : 'ok';
  } else {
    limitations.push('Fixed canary comparisons skipped because expectedCanaries was not provided.');
  }

  let captivePortal: ProbeStatus<CaptivePortalEvidence> = { state: 'skipped', details: { redirected: false, headerMarkers: [] } };
  let connectivity: ProbeStatus<{ checks: ConnectivityResult[] }> = { state: 'skipped', details: { checks: [] } };
  let proxy: ProbeStatus<{ markers: string[] }> = { state: 'skipped', details: { markers: [] } };
  let stability: ProbeStatus<{ samplesMs: number[]; jitterMs: number; varianceMs: number }> = { state: 'skipped', details: { samplesMs: [], jitterMs: 0, varianceMs: 0 } };

  if (config.diagEndpoint) {
    const tp = performance.now();
    const evidence = await runDiagFetch(config.diagEndpoint, fetchTimeout);
    const portalFindings = classifyPortalEvidence(evidence);
    findings.push(...portalFindings);
    captivePortal = { state: portalFindings.length ? 'warning' : 'ok', details: evidence };
    timings.push({ probe: 'captive-portal', durationMs: performance.now() - tp });

    const pr = analyzeProxyHeaders(evidence.headerMarkers);
    if (pr.finding) findings.push(pr.finding);
    proxy = { state: pr.markers.length ? 'warning' : 'ok', details: { markers: pr.markers } };

    const urls = config.connectivityUrls?.length ? config.connectivityUrls : DEFAULT_CONNECTIVITY_URLS;
    const tc = performance.now();
    const checks = await Promise.all(urls.map((url) => fetchConnectivity(url, fetchTimeout)));
    connectivity = { state: checks.some((c) => c.result !== 'ok') ? 'warning' : 'ok', details: { checks } };
    timings.push({ probe: 'connectivity', durationMs: performance.now() - tc });

    const runs = Math.max(1, config.runs?.diagPing ?? 3);
    const samplesMs: number[] = [];
    for (let i = 0; i < runs; i++) {
      const s = performance.now();
      await runDiagFetch(config.diagEndpoint, fetchTimeout);
      samplesMs.push(performance.now() - s);
    }
    const mean = samplesMs.reduce((a, b) => a + b, 0) / samplesMs.length;
    const varianceMs = samplesMs.reduce((a, b) => a + (b - mean) ** 2, 0) / samplesMs.length;
    const jitterMs = Math.sqrt(varianceMs);
    stability = { state: 'ok', details: { samplesMs, jitterMs, varianceMs } };
  } else {
    limitations.push('diagEndpoint not provided; portal, proxy, connectivity and stability probes skipped.');
  }

  return {
    overallLevel: aggregateSeverity(findings),
    findings,
    limitations,
    timings,
    probes: {
      dns: { state: 'ok', details: { records: dnsRecords } },
      nxDomainHijack: { state: nx.suspiciousResolvers.length ? 'warning' : 'ok', details: { suspiciousResolvers: nx.suspiciousResolvers, testDomain: randomName } },
      canaries: { state: canaryState, details: { checked: config.expectedCanaries?.map((c) => c.name) ?? [], mismatches: canaryMismatches } },
      captivePortal,
      connectivity,
      proxyHeuristics: proxy,
      stability
    }
  };
}

async function fetchConnectivity(url: string, timeoutMs: number): Promise<ConnectivityResult> {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method: 'GET', credentials: 'omit', signal: c.signal, cache: 'no-store' });
    if (res.ok) return { url, result: 'ok', status: res.status };
    if (res.status === 403 || res.status === 451) return { url, result: 'blocked', status: res.status };
    return { url, result: 'unknown', status: res.status };
  } catch (error) {
    const msg = (error as Error).message.toLowerCase();
    if (msg.includes('abort')) return { url, result: 'timeout', error: msg };
    if (msg.includes('dns') || msg.includes('name')) return { url, result: 'dns-like-failure', error: msg };
    if (msg.includes('tls') || msg.includes('certificate')) return { url, result: 'tls-like-failure', error: msg };
    if (msg.includes('blocked') || msg.includes('refused')) return { url, result: 'blocked', error: msg };
    return { url, result: 'unknown', error: msg };
  } finally {
    clearTimeout(t);
  }
}
