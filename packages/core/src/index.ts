import type {
  CaptivePortalEvidence,
  ConnectivityResult,
  DnsProbeResult,
  EdgeCheckConfig,
  EdgeCheckReport,
  Finding,
  ProbeStatus,
  ProbeSummaryItem,
  ProbeTiming,
  ResolverId,
  SkippedProbe
} from '@edgecheck/types';
import { runDohQuery } from '@edgecheck/doh';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '@edgecheck/dns-anomaly';
import { classifyPortalEvidence, runDiagFetch } from '@edgecheck/captive-portal';
import { analyzeProxyHeaders } from '@edgecheck/proxy-heuristics';
import { aggregateConfidence, aggregateRecommendedActions, aggregateSeverity } from '@edgecheck/scoring';
export * from '@edgecheck/types';

const DEFAULT_RESOLVERS: ResolverId[] = ['cloudflare', 'google'];
const DEFAULT_CONNECTIVITY_URLS = ['https://diag.behavent.io/v1/ping'];

export async function runEdgeCheck(config: EdgeCheckConfig): Promise<EdgeCheckReport> {
  const findings: Finding[] = [];
  const timings: ProbeTiming[] = [];
  const skipped: SkippedProbe[] = [];
  const limitations: string[] = [
    'Results are heuristic signals from browser-safe APIs and are not guarantees.',
    'No privileged packet capture, host firewall telemetry, or native DNS stack inspection is performed.'
  ];

  const resolvers = config.includeQuad9 ? [...DEFAULT_RESOLVERS, 'quad9'] : (config.dohResolvers?.length ? config.dohResolvers : DEFAULT_RESOLVERS);
  const dohTimeout = config.timeoutsMs?.doh ?? 2500;
  const fetchTimeout = config.timeoutsMs?.fetch ?? 3000;
  const dnsRecords: DnsProbeResult[] = [];

  const t0 = performance.now();
  for (const resolver of resolvers) dnsRecords.push(await runDohQuery(resolver, config.canaryDomain, dohTimeout));
  timings.push({ probe: 'doh', durationMs: performance.now() - t0 });

  const randomName = `${Math.random().toString(36).slice(2)}.${config.canaryDomain}`;
  const tNx = performance.now();
  const nxResults = await Promise.all(resolvers.map((r) => runDohQuery(r, randomName, dohTimeout)));
  const nx = detectNxDomainHijack(nxResults, randomName);
  if (nx.finding) findings.push(nx.finding);
  timings.push({ probe: 'nxdomain', durationMs: performance.now() - tNx });

  let canaryState: 'ok' | 'warning' | 'skipped' = 'skipped';
  let canaryMismatches: string[] = [];
  if (config.expectedCanaries?.length) {
    const extra: DnsProbeResult[] = [];
    for (const canary of config.expectedCanaries) for (const r of resolvers) extra.push(await runDohQuery(r, canary.name, dohTimeout));
    dnsRecords.push(...extra);
    const evald = evaluateCanaryExpectations(config.expectedCanaries, extra);
    canaryMismatches = evald.mismatches;
    findings.push(...evald.findings);
    canaryState = evald.state;
    if (evald.state === 'skipped' && evald.reason) skipped.push({ probeId: 'canaries', reason: evald.reason });
  } else {
    skipped.push({ probeId: 'canaries', reason: 'not configured' });
  }

  let captivePortal: ProbeStatus<CaptivePortalEvidence> = { state: 'skipped', details: { redirectChainLength: 0, headerMarkers: [] } };
  let connectivity: ProbeStatus<{ checks: ConnectivityResult[] }> = { state: 'skipped', details: { checks: [] } };
  let proxy: ProbeStatus<{ markers: string[] }> = { state: 'skipped', details: { markers: [] } };
  let stability: ProbeStatus<{ samplesMs: number[]; jitterMs: number; varianceMs: number; averageMs: number }> = {
    state: 'skipped', details: { samplesMs: [], jitterMs: 0, varianceMs: 0, averageMs: 0 }
  };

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
    const averageMs = samplesMs.reduce((a, b) => a + b, 0) / samplesMs.length;
    const varianceMs = samplesMs.reduce((a, b) => a + (b - averageMs) ** 2, 0) / samplesMs.length;
    const jitterMs = Math.sqrt(varianceMs);
    stability = { state: 'ok', details: { samplesMs, jitterMs, varianceMs, averageMs } };
  } else {
    ['captivePortal', 'proxyHeuristics', 'connectivity', 'stability'].forEach((probeId) => skipped.push({ probeId, reason: 'diagEndpoint not provided' }));
  }

  const level = aggregateSeverity(findings);
  const confidence = aggregateConfidence(findings);
  const recommendedActions = aggregateRecommendedActions(findings);
  const summary = findings.length
    ? `${findings.length} finding(s) detected with overall ${level} risk.`
    : 'No direct anomalies detected by configured probes.';

  const probes = {
    dns: { state: 'ok', details: { records: dnsRecords } },
    nxDomainHijack: { state: nx.suspiciousResolvers.length ? 'warning' : 'ok', details: { suspiciousResolvers: nx.suspiciousResolvers, testDomain: randomName } },
    canaries: { state: canaryState, details: { checked: config.expectedCanaries?.map((c) => c.name) ?? [], mismatches: canaryMismatches } },
    captivePortal,
    connectivity,
    proxyHeuristics: proxy,
    stability
  };

  const probeSummary: ProbeSummaryItem[] = Object.entries(probes).map(([probeId, probe]) => ({
    probeId,
    state: probe.state,
    reason: probe.state === 'skipped' ? (skipped.find((s) => s.probeId === probeId)?.reason ?? 'not run') : probe.state
  }));

  return { level, summary, confidence, findings, probeSummary, skipped, limitations, recommendedActions, timings, probes };
}

async function fetchConnectivity(url: string, timeoutMs: number): Promise<ConnectivityResult> {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method: 'GET', credentials: 'omit', signal: c.signal, cache: 'no-store' });
    if (res.ok) return { url, result: 'ok', status: res.status };
    if (res.status === 403 || res.status === 451) return { url, result: 'http-blocked', status: res.status };
    return { url, result: 'unknown', status: res.status };
  } catch (error) {
    const msg = (error as Error).message.toLowerCase();
    if (msg.includes('abort')) return { url, result: 'timeout', error: msg };
    if (msg.includes('dns') || msg.includes('name')) return { url, result: 'dns-like-failure', error: msg };
    if (msg.includes('tls') || msg.includes('certificate')) return { url, result: 'tls-like-failure', error: msg };
    if (msg.includes('blocked') || msg.includes('refused')) return { url, result: 'http-blocked', error: msg };
    return { url, result: 'unknown', error: msg };
  } finally {
    clearTimeout(t);
  }
}
