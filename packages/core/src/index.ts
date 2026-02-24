import type {
  CaptivePortalEvidence,
  ConnectivityResult,
  DnsProbeResult,
  DualPathVariantOutcome,
  EdgeCheckConfig,
  EdgeCheckMode,
  EdgeCheckReport,
  Finding,
  PolicyApplied,
  ProbeStatus,
  ProbeSummaryItem,
  ProbeTiming,
  ResolverId,
  SkippedProbe
} from '@edgecheck/types';
import { runDohQuery } from '@edgecheck/doh';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '@edgecheck/dns-anomaly';
import { classifyPortalEvidence, runDiagFetch, runDiagRequestVariant } from '@edgecheck/captive-portal';
import { analyzeProxyHeaders } from '@edgecheck/proxy-heuristics';
import { aggregateConfidence, aggregateRecommendedActions, aggregateSeverity } from '@edgecheck/scoring';
export * from '@edgecheck/types';

const DEFAULT_RESOLVERS: ResolverId[] = ['cloudflare', 'google'];
const DEFAULT_CONNECTIVITY_URLS = ['https://diag.behavent.io/v1/ping'];
const DEFAULT_STUN_URLS = ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'];

export async function runEdgeCheck(config: EdgeCheckConfig): Promise<EdgeCheckReport> {
  const findings: Finding[] = [];
  const timings: ProbeTiming[] = [];
  const skipped: SkippedProbe[] = [];
  const limitations: string[] = [
    'Results are heuristic signals from browser-safe APIs and are not guarantees.',
    'No privileged packet capture, host firewall telemetry, or native DNS stack inspection is performed.',
    'WebRTC egress checks are best-effort and may be unavailable when STUN is blocked or browser privacy features are enabled.'
  ];

  const mode: EdgeCheckMode = config.policy?.mode ?? 'safe';
  const disableOnCorporate = config.policy?.disableOnCorporate ?? true;
  const allowThirdPartyConnectivityUrls = config.policy?.allowThirdPartyConnectivityUrls ?? false;
  const allowWebrtc = mode === 'deep' && (config.policy?.allowWebrtc ?? false) && (config.webrtc?.enabled ?? true);
  const policyApplied: PolicyApplied = {
    disableOnCorporate,
    allowWebrtc,
    allowThirdPartyConnectivityUrls,
    gatedProbes: []
  };

  const resolvers: ResolverId[] = config.includeQuad9 ? [...DEFAULT_RESOLVERS, 'quad9'] : (config.dohResolvers?.length ? config.dohResolvers : DEFAULT_RESOLVERS);
  const dohTimeout = config.timeoutsMs?.doh ?? 2500;
  const fetchTimeout = config.timeoutsMs?.fetch ?? 3000;
  const dnsRecords: DnsProbeResult[] = [];

  const t0 = performance.now();
  for (const resolver of resolvers) dnsRecords.push(await runDohQuery(resolver, config.canaryDomain, 'A', dohTimeout));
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
        extra.push(await runDohQuery(r, canary.name, 'CNAME', dohTimeout));
      }
    }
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
  let webrtcEgress: ProbeStatus<{ srflxCandidateCount: number; hint?: string }> = {
    state: 'skipped', details: { srflxCandidateCount: 0 }
  };
  let dualPathIntegrity: ProbeStatus<{ variants: DualPathVariantOutcome[] }> = { state: 'skipped', details: { variants: [] } };
  let dualPathPolicyMediationLikely = false;

  let networkContext: EdgeCheckReport['networkContext'];
  if (config.diagEndpoint) {
    const tp = performance.now();
    const evidence = await runDiagFetch(config.diagEndpoint, fetchTimeout);
    networkContext = evidence.diagNetworkContext;
    if (networkContext && !(config.debug?.includeMatchedRuleIds ?? false)) delete networkContext.matchedRuleIds;

    const portalFindings = classifyPortalEvidence(evidence);
    findings.push(...portalFindings);
    captivePortal = { state: portalFindings.length ? 'warning' : 'ok', details: evidence };
    timings.push({ probe: 'captive-portal', durationMs: performance.now() - tp });

    const pr = analyzeProxyHeaders(evidence.headerMarkers);
    if (pr.finding) findings.push(pr.finding);
    proxy = { state: pr.markers.length ? 'warning' : 'ok', details: { markers: pr.markers } };

    const corporateManaged = networkContext?.networkType === 'corporate' && disableOnCorporate;
    const dualPathConfig = config.dualPath ?? {};
    const dualPathEnabled = dualPathConfig.enabled ?? true;
    if (dualPathEnabled) {
      const requested: Array<'A' | 'B' | 'C'> = dualPathConfig.variants?.length ? dualPathConfig.variants : ['A', 'B'];
      const variantsToRun = requested.filter((variant) => !(variant === 'C' && corporateManaged && mode !== 'deep'));
      if (variantsToRun.length !== requested.length) {
        const reason = 'corporate SAFE gating skipped dual-path variant C';
        skipped.push({ probeId: 'dualPathIntegrity', reason });
        policyApplied.gatedProbes.push({ probeId: 'dualPathIntegrity', reason });
      }
    const td = performance.now();
    const variants = await Promise.all(
        variantsToRun.map((variant) =>
          runDiagRequestVariant({
            diagEndpoint: config.diagEndpoint!,
            variant,
            timeoutMs: dualPathConfig.timeoutMs ?? 4000,
            signingEnabled: config.diagSigning?.enabled ?? false,
            verificationKey: config.diagSigning?.verificationKey
          })
        )
      );
      const dualPathFindings = classifyDualPathIntegrity(variants);
      findings.push(...dualPathFindings);
      const hasHigh = dualPathFindings.some((f) => f.level === 'high');
      const hasMediumOrLow = !hasHigh && dualPathFindings.some((f) => f.level === 'medium' || f.level === 'low');
      dualPathPolicyMediationLikely = hasHigh || hasMediumOrLow;
      dualPathIntegrity = {
        state: variants.length
          ? hasHigh
            ? 'error'
            : hasMediumOrLow
              ? 'warning'
              : 'ok'
          : 'skipped',
        details: { variants }
      };
      timings.push({ probe: 'dual-path-integrity', durationMs: performance.now() - td });
      if (!variants.length) skipped.push({ probeId: 'dualPathIntegrity', reason: 'no variants allowed by policy' });
    } else {
      skipped.push({ probeId: 'dualPathIntegrity', reason: 'disabled by config' });
    }

    const diagOrigin = new URL(config.diagEndpoint).origin;
    const requestedUrls = config.connectivityUrls?.length ? config.connectivityUrls : DEFAULT_CONNECTIVITY_URLS;
    const allowedUrls: string[] = [];
    for (const url of requestedUrls) {
      let shareDiagOrigin = false;
      try {
        shareDiagOrigin = new URL(url).origin === diagOrigin;
      } catch {
        skipped.push({ probeId: 'connectivity', reason: `invalid connectivity URL: ${url}` });
        continue;
      }
      if (!allowThirdPartyConnectivityUrls && !shareDiagOrigin) {
        skipped.push({ probeId: 'connectivity', reason: `third-party URL not allowed by policy: ${new URL(url).origin}` });
        continue;
      }
      if (corporateManaged && !shareDiagOrigin) {
        const reason = 'corporate network gating disabled third-party connectivity probes';
        skipped.push({ probeId: 'connectivity', reason });
        policyApplied.gatedProbes.push({ probeId: 'connectivity', reason });
        continue;
      }
      if (mode === 'safe' && !shareDiagOrigin) {
        skipped.push({ probeId: 'connectivity', reason: 'safe mode only allows diag-origin connectivity checks' });
        continue;
      }
      allowedUrls.push(url);
    }

    const tc = performance.now();
    const checks = await Promise.all(allowedUrls.map((url) => fetchConnectivity(url, fetchTimeout)));
    connectivity = {
      state: checks.length === 0 ? 'skipped' : checks.some((c) => c.result !== 'ok') ? 'warning' : 'ok',
      details: { checks }
    };
    if (!checks.length) skipped.push({ probeId: 'connectivity', reason: 'no connectivity URLs allowed by policy' });
    timings.push({ probe: 'connectivity', durationMs: performance.now() - tc });

    const runs = Math.max(1, mode === 'safe' ? 1 : (config.runs?.diagPing ?? 3));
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

    if (mode !== 'deep') {
      const reason = 'safe mode disables WebRTC egress probe';
      skipped.push({ probeId: 'webrtcEgress', reason });
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0 } };
    } else if (!allowWebrtc) {
      const reason = 'WebRTC probe disabled by policy';
      skipped.push({ probeId: 'webrtcEgress', reason });
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0 } };
    } else if (corporateManaged) {
      const reason = 'corporate network gating disabled WebRTC egress probe';
      skipped.push({ probeId: 'webrtcEgress', reason });
      policyApplied.gatedProbes.push({ probeId: 'webrtcEgress', reason });
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0 } };
    } else {
      const tw = performance.now();
      const result = await runWebrtcProbe(config.webrtc?.stunUrls ?? DEFAULT_STUN_URLS, config.webrtc?.timeoutMs ?? 3000);
      webrtcEgress = result.status;
      if (result.skippedReason) skipped.push({ probeId: 'webrtcEgress', reason: result.skippedReason });
      timings.push({ probe: 'webrtc-egress', durationMs: performance.now() - tw });
    }

    const indicators = generateIndicators({
      networkContext,
      diagPrivacyRelay: evidence.diagPrivacyRelay,
      proxyMarkers: proxy.details.markers,
      webrtcHint: webrtcEgress.details.hint,
      mode,
      allowWebrtc,
      dualPathPolicyMediationLikely,
      nxDomainHijackDetected: nx.suspiciousResolvers.length > 0,
      includeMatchedRuleIds: config.debug?.includeMatchedRuleIds ?? false
    });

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
      stability,
      webrtcEgress,
      dualPathIntegrity
    };

    const probeSummary: ProbeSummaryItem[] = Object.entries(probes).map(([probeId, probe]) => ({
      probeId,
      state: probe.state as ProbeSummaryItem['state'],
      reason: probe.state === 'skipped' ? (skipped.find((s) => s.probeId === probeId)?.reason ?? 'not run') : probe.state
    }));

    return {
      level,
      summary,
      confidence,
      mode,
      policyApplied,
      networkContext,
      indicators,
      findings,
      probeSummary,
      skipped,
      limitations,
      recommendedActions,
      timings,
      probes: probes as EdgeCheckReport['probes']
    };
  }

  ['captivePortal', 'proxyHeuristics', 'connectivity', 'stability', 'webrtcEgress', 'dualPathIntegrity'].forEach((probeId) => skipped.push({ probeId, reason: 'diagEndpoint not provided' }));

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
    stability,
    webrtcEgress,
    dualPathIntegrity
  };

  const probeSummary: ProbeSummaryItem[] = Object.entries(probes).map(([probeId, probe]) => ({
    probeId,
    state: probe.state as ProbeSummaryItem['state'],
    reason: probe.state === 'skipped' ? (skipped.find((s) => s.probeId === probeId)?.reason ?? 'not run') : probe.state
  }));

  return {
    level,
    summary,
    confidence,
    mode,
    policyApplied,
    findings,
    probeSummary,
    skipped,
    limitations,
    recommendedActions,
    timings,
    probes: probes as EdgeCheckReport['probes']
  };
}

export function classifyDualPathIntegrity(variants: DualPathVariantOutcome[]): Finding[] {
  if (variants.length < 2) return [];
  const findings: Finding[] = [];
  const recommendedActions = ['Avoid sensitive activity on this network.', 'Use a VPN and retest.', 'Switch to a different network.', 'If captive portal suspected: complete login then re-run.'];
  const signedJson = variants.find((v) => v.signatureVerified === true && v.contentType?.includes('application/json'));
  const htmlLike = variants.find((v) => v.redirected || v.bodyShape === 'html' || v.contentType?.toLowerCase().includes('text/html'));
  const signatureFailed = variants.find((v) => v.signatureVerified === false);
  const blocked = variants.find((v) => !v.success || v.error?.toLowerCase().includes('abort'));
  const baseline = variants.find((v) => v.variant === 'A');

  if ((signedJson && htmlLike) || signatureFailed) {
    findings.push({
      category: 'transport-integrity',
      level: 'high',
      confidence: 0.9,
      reason: signatureFailed
        ? 'Dual-path signature verification failed for at least one variant; policy-based interception/traffic mediation likely.'
        : 'Different request variants received mixed signed JSON and HTML/redirect behavior; policy-based interception/traffic mediation likely.',
      evidence: summarizeDualPathEvidence(variants),
      recommendedActions
    });
    return findings;
  }

  const missingHeaderInSome = variants.some((v) => !v.hasDiagHeader) && variants.some((v) => v.hasDiagHeader);
  if ((baseline?.success && blocked && blocked.variant !== 'A') || missingHeaderInSome) {
    findings.push({
      category: 'transport-integrity',
      level: 'medium',
      confidence: 0.68,
      reason: missingHeaderInSome
        ? 'Dual-path variants were treated inconsistently (expected diag header missing on some responses); policy-based interception/traffic mediation likely.'
        : 'Baseline succeeded while another dual-path variant failed/blocked; policy-based interception/traffic mediation likely.',
      evidence: summarizeDualPathEvidence(variants),
      recommendedActions
    });
  }

  const minLatency = Math.min(...variants.map((v) => v.latencyMs));
  const maxLatency = Math.max(...variants.map((v) => v.latencyMs));
  if (maxLatency > minLatency * 2.5 && !findings.length) {
    findings.push({
      category: 'transport-integrity',
      level: 'low',
      confidence: 0.35,
      reason: 'Dual-path latency differed significantly across variants. This can indicate traffic mediation but is weak on its own.',
      evidence: summarizeDualPathEvidence(variants),
      recommendedActions
    });
  }

  return findings;
}

function summarizeDualPathEvidence(variants: DualPathVariantOutcome[]) {
  return {
    variants: variants.map((variant) => ({
      variant: variant.variant,
      method: variant.method,
      success: variant.success,
      status: variant.status,
      redirected: variant.redirected,
      finalOrigin: variant.finalOrigin,
      contentType: variant.contentType,
      hasDiagHeader: variant.hasDiagHeader,
      signatureVerified: variant.signatureVerified,
      latencyMs: Math.round(variant.latencyMs)
    }))
  };
}

export function parseWebrtcCandidate(candidate: string): { type?: string; addressHint?: string } {
  const tokens = candidate.split(' ');
  const typeIndex = tokens.findIndex((t) => t === 'typ');
  const type = typeIndex >= 0 ? tokens[typeIndex + 1] : undefined;
  const address = tokens[4];
  return {
    type,
    addressHint: type === 'srflx' && address ? toAddressHint(address) : undefined
  };
}

function toAddressHint(address: string): string {
  if (address.includes(':')) {
    return address.split(':').slice(0, 2).join(':') + '::/32';
  }
  const octets = address.split('.');
  if (octets.length === 4) return `${octets[0]}.${octets[1]}.x.x`;
  return 'unknown';
}

async function runWebrtcProbe(stunUrls: string[], timeoutMs: number): Promise<{
  status: ProbeStatus<{ srflxCandidateCount: number; hint?: string }>;
  skippedReason?: string;
}> {
  if (typeof RTCPeerConnection === 'undefined') {
    return {
      status: { state: 'skipped', details: { srflxCandidateCount: 0 } },
      skippedReason: 'WebRTC unavailable in this browser/runtime'
    };
  }

  return new Promise((resolve) => {
    const pc = new RTCPeerConnection({ iceServers: stunUrls.map((url) => ({ urls: url })) });
    let srflxHints: string[] = [];
    let done = false;

    const finish = (status: ProbeStatus<{ srflxCandidateCount: number; hint?: string }>, skippedReason?: string) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      pc.close();
      resolve({ status, skippedReason });
    };

    pc.createDataChannel('edgecheck');
    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        if (!srflxHints.length) {
          finish({ state: 'skipped', details: { srflxCandidateCount: 0 } }, 'no srflx candidates / STUN blocked');
          return;
        }
        finish({ state: 'ok', details: { srflxCandidateCount: srflxHints.length, hint: srflxHints[0] } });
        return;
      }
      const parsed = parseWebrtcCandidate(event.candidate.candidate);
      if (parsed.type === 'srflx' && parsed.addressHint) srflxHints.push(parsed.addressHint);
    };

    const timer = setTimeout(() => {
      if (!srflxHints.length) {
        finish({ state: 'skipped', details: { srflxCandidateCount: 0 } }, 'no srflx candidates / STUN blocked');
      } else {
        finish({ state: 'ok', details: { srflxCandidateCount: srflxHints.length, hint: srflxHints[0] } });
      }
    }, timeoutMs);

    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .catch(() => finish({ state: 'error', details: { srflxCandidateCount: 0 } }, 'WebRTC ICE gathering failed'));
  });
}

function generateIndicators(params: {
  networkContext?: EdgeCheckReport['networkContext'];
  diagPrivacyRelay?: CaptivePortalEvidence['diagPrivacyRelay'];
  proxyMarkers: string[];
  webrtcHint?: string;
  mode: EdgeCheckMode;
  allowWebrtc: boolean;
  dualPathPolicyMediationLikely: boolean;
  nxDomainHijackDetected: boolean;
  includeMatchedRuleIds: boolean;
}): EdgeCheckReport['indicators'] {
  const indicators: EdgeCheckReport['indicators'] = {};

  const managedReasonCodes: string[] = [];
  let managedScore = 0;
  if (params.networkContext?.networkType === 'corporate') {
    managedScore += 2;
    managedReasonCodes.push('NETWORK_TYPE_CORPORATE');
  }
  if (params.dualPathPolicyMediationLikely) {
    managedScore += 2;
    managedReasonCodes.push('DUAL_PATH_POLICY_MEDIATION');
  }
  if (params.proxyMarkers.length) {
    managedScore += 1;
    managedReasonCodes.push('PROXY_HEADER_HEURISTICS');
  }
  if (params.nxDomainHijackDetected) {
    managedReasonCodes.push('DNS_TAMPERING_SIGNAL');
  }
  indicators.managedNetworkLikely = {
    level: managedScore >= 4 ? 'high' : managedScore >= 2 ? 'medium' : managedScore >= 1 ? 'low' : 'none',
    confidence: managedScore >= 4 ? 0.85 : managedScore >= 2 ? 0.7 : managedScore >= 1 ? 0.45 : 0.25,
    reasonCodes: managedReasonCodes.length ? managedReasonCodes : ['NO_MATCH']
  };

  if (params.diagPrivacyRelay?.level) {
    indicators.privacyRelayLikely = {
      level: params.diagPrivacyRelay.level,
      confidence: params.diagPrivacyRelay.confidence ?? 0.8,
      reasonCodes: params.diagPrivacyRelay.reasonCodes ?? ['DIAG_ENDPOINT_SIGNAL'],
      matchedRuleIds: params.includeMatchedRuleIds ? params.diagPrivacyRelay.matchedRuleIds : undefined
    };
  } else {
    const reasonCodes: string[] = [];
    let score = 0;
    if (params.networkContext?.networkType === 'hosting') {
      score += 2;
      reasonCodes.push('NETWORK_TYPE_HOSTING');
    }
    if (params.proxyMarkers.length) {
      score += 1;
      reasonCodes.push('PROXY_HEADER_HEURISTICS');
    }
    if (params.mode === 'deep' && params.allowWebrtc && params.webrtcHint) {
      score += 1;
      reasonCodes.push('WEBRTC_MISMATCH_SUPPORTING');
    }

    const level = score >= 4 ? 'high' : score >= 3 ? 'medium' : score >= 1 ? 'low' : 'none';
    indicators.privacyRelayLikely = { level, confidence: score >= 4 ? 0.84 : score >= 3 ? 0.66 : score >= 1 ? 0.4 : 0.2, reasonCodes };
  }

  if (params.mode === 'deep' && params.allowWebrtc) {
    const mismatch = Boolean(params.webrtcHint && params.networkContext?.networkType === 'hosting');
    indicators.webrtcEgressMismatch = {
      detected: mismatch,
      confidence: mismatch ? 0.45 : 0.2,
      details: params.webrtcHint ? { diagHint: params.networkContext?.networkType, webrtcHint: params.webrtcHint } : undefined
    };
  }

  return indicators;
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
