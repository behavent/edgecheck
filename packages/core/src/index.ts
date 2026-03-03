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
  SkippedProbe,
  SeverityLevel,
  UserFriendlyReport,
  FriendlyGroup
} from '@edgecheck/types';
import { runDohQuery } from '@edgecheck/doh';
import { detectNxDomainHijack, evaluateCanaryExpectations } from '@edgecheck/dns-anomaly';
import { classifyPortalEvidence, runDiagFetch, runDiagRequestVariant } from '@edgecheck/captive-portal';
import { analyzeProxyHeaders } from '@edgecheck/proxy-heuristics';
import { aggregateConfidence, aggregateRecommendedActions, aggregateSeverity } from '@edgecheck/scoring';
export * from '@edgecheck/types';

const DEFAULT_RESOLVERS: ResolverId[] = ['cloudflare', 'google'];
const DEFAULT_CONNECTIVITY_URLS = ['https://diag.example.com/v1/ping'];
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
  let webrtcEgress: ProbeStatus<{ srflxCandidateCount: number; hostCandidateCount: number; hint?: string }> = {
    state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 }
  };
  let quic: ProbeStatus<{ nextHopProtocol: string; isH3: boolean }> = {
    state: 'skipped', details: { nextHopProtocol: 'unknown', isH3: false }
  };
  let dualPathIntegrity: ProbeStatus<{ variants: DualPathVariantOutcome[] }> = { state: 'skipped', details: { variants: [] } };
  let dualPathPolicyMediationLikely = false;

  let networkContext: EdgeCheckReport['networkContext'];
  let indicators: EdgeCheckReport['indicators'];

  if (config.diagEndpoint) {
    const tp = performance.now();
    const evidence = await runDiagFetch(config.diagEndpoint, fetchTimeout);
    networkContext = evidence.diagNetworkContext;
    if (networkContext && !(config.debug?.includeMatchedRuleIds ?? false)) delete networkContext.matchedRuleIds;

    const portalFindings = classifyPortalEvidence(evidence);
    findings.push(...portalFindings);
    captivePortal = { state: portalFindings.length ? 'warning' : 'ok', details: evidence };
    timings.push({ probe: 'captive-portal', durationMs: performance.now() - tp });

    const tq = performance.now();
    const performanceEntries = performance.getEntriesByName(config.diagEndpoint) as PerformanceResourceTiming[];
    const lastFetch = performanceEntries.at(-1);
    const nextHopProtocol = lastFetch?.nextHopProtocol ?? 'unknown';
    const isH3 = nextHopProtocol.includes('h3') || nextHopProtocol.includes('quic');
    quic = { state: isH3 ? 'ok' : 'warning', details: { nextHopProtocol, isH3 } };
    timings.push({ probe: 'quic', durationMs: performance.now() - tq });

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
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } };
    } else if (!allowWebrtc) {
      const reason = 'WebRTC probe disabled by policy';
      skipped.push({ probeId: 'webrtcEgress', reason });
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } };
    } else if (corporateManaged) {
      const reason = 'corporate network gating disabled WebRTC egress probe';
      skipped.push({ probeId: 'webrtcEgress', reason });
      policyApplied.gatedProbes.push({ probeId: 'webrtcEgress', reason });
      webrtcEgress = { state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } };
    } else {
      const tw = performance.now();
      const result = await runWebrtcProbe(config.webrtc?.stunUrls ?? DEFAULT_STUN_URLS, config.webrtc?.timeoutMs ?? 3000);
      webrtcEgress = result.status;
      if (result.skippedReason) skipped.push({ probeId: 'webrtcEgress', reason: result.skippedReason });
      timings.push({ probe: 'webrtc-egress', durationMs: performance.now() - tw });
    }

    indicators = generateIndicators({
      networkContext,
      diagPrivacyRelay: evidence.diagPrivacyRelay,
      proxyMarkers: proxy.details.markers,
      webrtcHint: webrtcEgress.details.hint,
      dualPathPolicyMediationLikely,
      nxDomainHijackDetected: nx.suspiciousResolvers.length > 0,
      includeMatchedRuleIds: config.debug?.includeMatchedRuleIds ?? false,
      quicProbe: quic.details,
      webrtcProbe: webrtcEgress.details,
      mode,
      allowWebrtc,
      detectedSecurityServices: evidence.detectedSecurityServices,
      nxDomainRedirectIp: nxResults.find(r => r.ips && r.ips.length > 0)?.ips[0]
    });
  } else {
    ['captivePortal', 'proxyHeuristics', 'connectivity', 'stability', 'webrtcEgress', 'dualPathIntegrity'].forEach((probeId) =>
      skipped.push({ probeId, reason: 'diagEndpoint not provided' })
    );
  }

  const scores = computeReportScores({
    dnsRecords,
    nxResults,
    nxDomainHijackDetected: nx.suspiciousResolvers.length > 0,
    canaryMismatchDetected: canaryMismatches.length > 0,
    networkContext,
    diagPrivacyRelay: captivePortal.details.diagPrivacyRelay,
    mode,
    allowWebrtc,
    webrtcHint: webrtcEgress.details.hint,
    proxyMarkers: proxy.details.markers,
    dualPathVariants: dualPathIntegrity.details.variants,
    captivePortalDetails: captivePortal.details,
    diagSigningRequired: config.diagSigning?.enabled ?? false
  });

  const probes = {
    dns: { state: 'ok', details: { records: dnsRecords } },
    nxDomainHijack: { state: nx.suspiciousResolvers.length ? 'warning' : 'ok', details: { suspiciousResolvers: nx.suspiciousResolvers, testDomain: randomName } },
    canaries: { state: canaryState, details: { checked: config.expectedCanaries?.map((c) => c.name) ?? [], mismatches: canaryMismatches } },
    captivePortal,
    connectivity,
    proxyHeuristics: proxy,
    stability: stability,
    webrtcEgress,
    dualPathIntegrity,
    quic
  };

  // Confidence:
  // - If we have findings, use their weighted confidence.
  // - If we don't, derive a higher baseline from how many probes actually ran successfully.
  const level = toSeverityFromRisk(maxRiskLevel(scores.integrity.level, scores.managed.level));
  let confidence = aggregateConfidence(findings);
  if (!findings.length) {
    const totalProbeCount = Object.keys(probes).length || 1;
    const ranProbeCount = Object.values(probes).filter((p: any) => p.state !== 'skipped').length;
    const coverage = ranProbeCount / totalProbeCount; // 0.0 – 1.0

    const minClean = 0.6; // clean-network baseline lower bound
    const maxClean = 0.9; // upper bound when all probes ran
    const coverageBased = minClean + coverage * (maxClean - minClean);

    confidence = Number(Math.max(0.2, Math.min(0.99, coverageBased)).toFixed(2));
  }
  const recommendedActions = aggregateRecommendedActions(findings);
  const summary = findings.length
    ? `${findings.length} finding(s) detected with overall ${level} risk.`
    : 'No direct anomalies detected by configured probes.';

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
    indicators: bridgeIndicatorsFromScores(indicators, scores),
    scores,
    findings,
    probeSummary,
    skipped,
    limitations,
    recommendedActions,
    timings,
    probes: probes as EdgeCheckReport['probes'],
    friendly: toUserFriendlyReport({ level, summary, probes: probes as EdgeCheckReport['probes'], indicators, scores })
  };
}

function toUserFriendlyReport(params: {
  level: SeverityLevel;
  summary: string;
  probes: EdgeCheckReport['probes'];
  indicators?: EdgeCheckReport['indicators'];
  scores?: EdgeCheckReport['scores'];
}): UserFriendlyReport {
  const groups: FriendlyGroup[] = [];

  const proxyHeadersDetected = params.probes.proxyHeuristics.state !== 'ok' && params.probes.proxyHeuristics.state !== 'skipped';
  const privacyRelayLikely = (params.indicators?.privacyRelayLikely?.level ?? 'none') !== 'none';
  const vpnOrProxySuspected = proxyHeadersDetected || privacyRelayLikely;

  // 1. DNS Security
  const dnsState = params.probes.dns.state === 'ok' && params.probes.nxDomainHijack.state === 'ok' && params.probes.canaries.state !== 'warning' ? 'pass' : 'warn';
  groups.push({
    name: 'DNS Security',
    status: dnsState,
    description: dnsState === 'pass'
      ? 'Your network is using reliable address lookups (DNS) and showing no signs of redirection tampering.'
      : 'Potential issues detected in how your network looks up addresses. This can sometimes lead to being sent to the wrong website.'
  });

  // 2. Connection Integrity
  const integrityState = params.probes.captivePortal.state === 'ok' && params.probes.dualPathIntegrity.state === 'ok' ? 'pass' : params.probes.dualPathIntegrity.state === 'error' ? 'fail' : 'warn';
  groups.push({
    name: 'Connection Integrity',
    status: integrityState,
    description: integrityState === 'pass'
      ? 'Your connection appears direct and untampered.'
      : 'We detected signs that your connection might be filtered, intercepted, or redirected (e.g., by a login page or corporate proxy).'
  });

  // 3. Network Privacy (includes VPN/proxy/relay from proxy headers, WebRTC leak, or diag/ASN privacy-relay signal)
  const privacyState =
    params.probes.proxyHeuristics.state === 'ok' &&
    !params.indicators?.webrtcEgressMismatch?.detected &&
    !vpnOrProxySuspected
      ? 'pass'
      : 'warn';
  const privacyDescription =
    privacyState === 'pass'
      ? 'No obvious traces of proxies or IP address leaks were found.'
      : vpnOrProxySuspected
        ? 'Your connection appears to use a VPN, proxy, or privacy relay (e.g. from your network or ASN such as Cloudflare WARP).'
        : 'We found traces of intermediary network equipment or small privacy leaks that might reveal your approximate location.';
  groups.push({
    name: 'Network Privacy',
    status: privacyState,
    description: privacyDescription
  });

  // 4. Advanced Network Checks
  const advancedState = params.probes.quic.state === 'ok' && (params.indicators?.quicDowngradeDetected?.detected === false) ? 'pass' : 'warn';
  groups.push({
    name: 'Advanced Network Checks',
    status: advancedState,
    description: advancedState === 'pass'
      ? 'Advanced protocols (like HTTP/3) are working correctly, indicating a modern and unrestricted network.'
      : 'Advanced connection methods are being blocked or limited, which is common on highly managed corporate networks.'
  });

  let summary = 'Your network appears to be healthy and secure.';
  if (params.level === 'high') summary = 'Critical security issues or significant network tampering were detected. Caution is advised.';
  else if (params.level === 'medium') summary = 'Some network anomalies were found. This is common on corporate or public Wi-Fi but may impact privacy.';
  else if (params.level === 'low') summary = 'Minor network inconsistencies were detected, though your connection is likely safe for general use.';

  return { summary, groups, vpnOrProxySuspected };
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
    addressHint: (type === 'srflx' || type === 'host') && address ? toAddressHint(address) : undefined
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
  status: ProbeStatus<{ srflxCandidateCount: number; hostCandidateCount: number; hint?: string }>;
  skippedReason?: string;
}> {
  if (typeof RTCPeerConnection === 'undefined') {
    return {
      status: { state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } },
      skippedReason: 'WebRTC unavailable in this browser/runtime'
    };
  }

  return new Promise((resolve) => {
    const pc = new RTCPeerConnection({ iceServers: stunUrls.map((url) => ({ urls: url })) });
    let srflxHints: string[] = [];
    let hostCount = 0;
    let done = false;

    const finish = (status: ProbeStatus<{ srflxCandidateCount: number; hostCandidateCount: number; hint?: string }>, skippedReason?: string) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      pc.close();
      resolve({ status, skippedReason });
    };

    pc.createDataChannel('edgecheck');
    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        if (!srflxHints.length && hostCount === 0) {
          finish({ state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } }, 'no candidates gathered');
          return;
        }
        finish({ state: 'ok', details: { srflxCandidateCount: srflxHints.length, hostCandidateCount: hostCount, hint: srflxHints[0] } });
        return;
      }
      const parsed = parseWebrtcCandidate(event.candidate.candidate);
      if (parsed.type === 'srflx' && parsed.addressHint) srflxHints.push(parsed.addressHint);
      if (parsed.type === 'host') hostCount++;
    };

    const timer = setTimeout(() => {
      if (!srflxHints.length && hostCount === 0) {
        finish({ state: 'skipped', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } }, 'no candidates gathered');
      } else {
        finish({ state: 'ok', details: { srflxCandidateCount: srflxHints.length, hostCandidateCount: hostCount, hint: srflxHints[0] } });
      }
    }, timeoutMs);

    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .catch(() => finish({ state: 'error', details: { srflxCandidateCount: 0, hostCandidateCount: 0 } }, 'WebRTC ICE gathering failed'));
  });
}

function generateIndicators(params: {
  networkContext?: EdgeCheckReport['networkContext'];
  diagPrivacyRelay?: CaptivePortalEvidence['diagPrivacyRelay'];
  proxyMarkers: string[];
  webrtcHint?: string;
  dualPathPolicyMediationLikely: boolean;
  nxDomainHijackDetected: boolean;
  includeMatchedRuleIds: boolean;
  quicProbe?: { nextHopProtocol: string; isH3: boolean };
  webrtcProbe?: { hostCandidateCount: number; srflxCandidateCount: number };
  mode: EdgeCheckMode;
  allowWebrtc: boolean;
  detectedSecurityServices?: Array<{ header: string; service: string }>;
  nxDomainRedirectIp?: string;
}): EdgeCheckReport['indicators'] {
  const indicators: EdgeCheckReport['indicators'] = {};

  const managedReasonCodes: string[] = [];
  let managedScore = 0;
  if (params.networkContext?.networkType === 'corporate') {
    managedScore += 2;
    managedReasonCodes.push('NETWORK_TYPE_CORPORATE');
  }

  if (params.quicProbe && !params.quicProbe.isH3 && params.mode === 'deep') {
    // Non-H3 in deep mode when testing against H3 endpoint is a signal
    managedScore += 1;
    managedReasonCodes.push('QUIC_UDP_DOWNGRADE');
    indicators.quicDowngradeDetected = { detected: true, confidence: 0.65 };
  } else {
    indicators.quicDowngradeDetected = { detected: false, confidence: 0.2 };
  }

  if (params.webrtcProbe && params.webrtcProbe.hostCandidateCount === 0 && params.mode === 'deep') {
    managedScore += 1;
    managedReasonCodes.push('MDNS_LAN_ISOLATION');
    indicators.mDNSIsolationDetected = { detected: true, confidence: 0.7 };
  } else {
    indicators.mDNSIsolationDetected = { detected: false, confidence: 0.1 };
  }

  // Basic TLS check: browsers should support TLS 1.3
  if (params.networkContext?.tlsVersion && params.networkContext.tlsVersion !== 'TLSv1.3') {
    managedScore += 1;
    managedReasonCodes.push('TLS_VERSION_DOWNGRADE');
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

  // --- Security service header signals ---
  const highConfidenceServices = (params.detectedSecurityServices ?? []).filter((s) => {
    // Proxy/Zscaler/Netskope/Umbrella/PAN headers are definitive corporate service signals
    const strong = ['Zscaler', 'Netskope', 'Cisco Umbrella', 'Palo Alto GlobalProtect', 'Symantec/Broadcom Proxy', 'Cloudflare WARP'];
    return strong.includes(s.service);
  });
  if (highConfidenceServices.length > 0) {
    managedScore += 2;
    managedReasonCodes.push('SECURITY_SERVICE_HEADER_DETECTED');
  } else if ((params.detectedSecurityServices ?? []).length > 0) {
    managedScore += 1;
    managedReasonCodes.push('PROXY_HEADER_DETECTED');
  }

  // --- DNS interception detection ---
  const UMBRELLA_PREFIXES = ['146.112.', '208.67.'];
  const ZSCALER_KEYWORD = 'zscaler';
  let dnsInterceptionInfo: { detected: boolean; service?: string; confidence: number; reasonCode?: string } = { detected: false, confidence: 0 };
  if (params.nxDomainRedirectIp) {
    if (UMBRELLA_PREFIXES.some((prefix) => params.nxDomainRedirectIp!.startsWith(prefix))) {
      dnsInterceptionInfo = { detected: true, service: 'Cisco Umbrella', confidence: 0.9, reasonCode: 'UMBRELLA_NXDOMAIN_REDIRECT' };
      managedScore += 3;
      managedReasonCodes.push('UMBRELLA_NXDOMAIN_REDIRECT');
    } else if (params.nxDomainRedirectIp.includes(ZSCALER_KEYWORD)) {
      dnsInterceptionInfo = { detected: true, service: 'Zscaler', confidence: 0.85, reasonCode: 'ZSCALER_NXDOMAIN_REDIRECT' };
      managedScore += 3;
      managedReasonCodes.push('ZSCALER_NXDOMAIN_REDIRECT');
    }
  }

  indicators.managedNetworkLikely = {
    level: managedScore >= 4 ? 'high' : managedScore >= 2 ? 'medium' : managedScore >= 1 ? 'low' : 'none',
    confidence: managedScore >= 4 ? 0.85 : managedScore >= 2 ? 0.7 : managedScore >= 1 ? 0.45 : 0.25,
    reasonCodes: managedReasonCodes.length ? managedReasonCodes : ['NO_MATCH']
  };

  // Populate new indicators
  if (dnsInterceptionInfo.detected) {
    indicators.dnsInterceptionDetected = dnsInterceptionInfo;
  }
  if (params.detectedSecurityServices && params.detectedSecurityServices.length > 0) {
    indicators.detectedSecurityServices = params.detectedSecurityServices.map((s) => ({
      ...s,
      confidence: highConfidenceServices.some((h) => h.header === s.header) ? 0.9 : 0.5
    }));
  }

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



function mapScoreToRiskLevel(score: number): 'none' | 'low' | 'medium' | 'high' {
  if (score >= 0.8) return 'high';
  if (score >= 0.55) return 'medium';
  if (score >= 0.3) return 'low';
  return 'none';
}

function toSeverityFromRisk(level: 'none' | 'low' | 'medium' | 'high'): 'info' | 'low' | 'medium' | 'high' {
  return level === 'none' ? 'info' : level;
}

function maxRiskLevel(a: 'none' | 'low' | 'medium' | 'high', b: 'none' | 'low' | 'medium' | 'high'): 'none' | 'low' | 'medium' | 'high' {
  const order = { none: 0, low: 1, medium: 2, high: 3 };
  return order[a] >= order[b] ? a : b;
}

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, value));
}

function rankReasons(entries: Array<{ code: string; contribution: number }>): string[] {
  const byCode = new Map<string, number>();
  for (const entry of entries) byCode.set(entry.code, Math.max(byCode.get(entry.code) ?? 0, entry.contribution));
  return [...byCode.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([code]) => code);
}

function mapLikelyLevelToScore(level?: 'none' | 'low' | 'medium' | 'high', confidence = 1): number {
  const base = level === 'high' ? 0.9 : level === 'medium' ? 0.6 : level === 'low' ? 0.3 : 0;
  return clamp01(base * confidence);
}

export function computeReportScores(params: {
  dnsRecords: DnsProbeResult[];
  nxResults: DnsProbeResult[];
  nxDomainHijackDetected: boolean;
  canaryMismatchDetected: boolean;
  networkContext?: EdgeCheckReport['networkContext'];
  diagPrivacyRelay?: CaptivePortalEvidence['diagPrivacyRelay'];
  mode: EdgeCheckMode;
  allowWebrtc: boolean;
  webrtcHint?: string;
  proxyMarkers: string[];
  dualPathVariants: DualPathVariantOutcome[];
  captivePortalDetails: CaptivePortalEvidence;
  diagSigningRequired: boolean;
}): EdgeCheckReport['scores'] {
  const dnsReasons: Array<{ code: string; contribution: number }> = [];
  let dnsIntegrity = 0;
  if (params.nxDomainHijackDetected) {
    dnsIntegrity = Math.max(dnsIntegrity, 1);
    dnsReasons.push({ code: 'DNS_NXDOMAIN_HIJACK', contribution: 1 });
  }
  if (params.canaryMismatchDetected) {
    dnsIntegrity = Math.max(dnsIntegrity, 0.8);
    dnsReasons.push({ code: 'DNS_CANARY_CNAME_MISMATCH', contribution: 0.8 });
  }
  const nxStatuses = new Set(params.nxResults.map((result) => result.status));
  if (nxStatuses.has(3) && [...nxStatuses].some((status) => status !== 3)) {
    dnsIntegrity = Math.max(dnsIntegrity, 0.9);
    dnsReasons.push({ code: 'DNS_REF_NXDOMAIN_DIVERGENCE', contribution: 0.9 });
  }
  const primary = params.dnsRecords.filter((record) => record.query === (params.dnsRecords[0]?.query ?? ''));
  if (primary.length > 1) {
    const cnameSet = new Set(primary.map((r) => r.cnameChain.at(-1) ?? ''));
    const aSet = new Set(primary.map((r) => JSON.stringify([...r.ips].sort())));
    if (cnameSet.size > 1) {
      dnsIntegrity = Math.max(dnsIntegrity, 0.7);
      dnsReasons.push({ code: 'DNS_REF_FINAL_CNAME_DIVERGENCE', contribution: 0.7 });
    } else if (aSet.size > 1) {
      dnsIntegrity = Math.max(dnsIntegrity, 0.2);
      dnsReasons.push({ code: 'DNS_REF_ADDRESS_DIVERGENCE', contribution: 0.2 });
    }
  }

  const transportReasons: Array<{ code: string; contribution: number }> = [];
  let transportIntegrity = 0;
  const variants = params.dualPathVariants;
  const signatureFailed = variants.some((v) => v.signatureVerified === false);
  if (signatureFailed) {
    transportIntegrity = Math.max(transportIntegrity, 1);
    transportReasons.push({ code: 'TRANSPORT_SIGNED_DIAG_INVALID', contribution: 1 });
  }
  if (params.diagSigningRequired && variants.some((v) => v.signatureVerified === undefined)) {
    transportIntegrity = Math.max(transportIntegrity, 0.8);
    transportReasons.push({ code: 'TRANSPORT_SIGNED_DIAG_MISSING', contribution: 0.8 });
  }
  const portalLike = Boolean(params.captivePortalDetails.redirectChainLength > 0 || params.captivePortalDetails.bodyShape === 'html' || params.captivePortalDetails.contentType?.includes('text/html'));
  if (portalLike) {
    transportIntegrity = Math.max(transportIntegrity, 0.9);
    transportReasons.push({ code: 'TRANSPORT_CAPTIVE_PORTAL_SIGNATURE', contribution: 0.9 });
  }
  const verifiedJson = variants.some((v) => v.signatureVerified === true && v.bodyShape === 'json-ok');
  const portalVariant = variants.some((v) => v.redirected || v.bodyShape === 'html' || v.contentType?.includes('text/html'));
  const blockedVariant = variants.some((v) => !v.success || Boolean(v.error));
  const baselineOk = variants.some((v) => v.variant === 'A' && v.success);
  if (verifiedJson && portalVariant) {
    transportIntegrity = Math.max(transportIntegrity, 0.8);
    transportReasons.push({ code: 'TRANSPORT_DUALPATH_JSON_VS_PORTAL', contribution: 0.8 });
  } else if (baselineOk && blockedVariant) {
    transportIntegrity = Math.max(transportIntegrity, 0.6);
    transportReasons.push({ code: 'TRANSPORT_DUALPATH_BASELINE_OK_VARIANT_BLOCKED', contribution: 0.6 });
  } else if (variants.length >= 2) {
    const minLatency = Math.min(...variants.map((v) => v.latencyMs));
    const maxLatency = Math.max(...variants.map((v) => v.latencyMs));
    if (maxLatency > minLatency * 2.5) {
      transportIntegrity = Math.max(transportIntegrity, 0.2);
      transportReasons.push({ code: 'TRANSPORT_DUALPATH_LATENCY_DIVERGENCE', contribution: 0.2 });
    }
  }

  const networkType = params.networkContext?.networkType ?? 'unknown';
  const contextConfidence = clamp01(params.networkContext?.confidence ?? 0);
  const contextManaged = networkType === 'corporate'
    ? 0.7 * contextConfidence
    : networkType === 'hosting'
      ? 0.3 * contextConfidence
      : networkType === 'residential' || networkType === 'mobile'
        ? 0.1 * contextConfidence
        : 0.1;
  const managedContextReasons = [{
    code: `CTX_MANAGED_${String(networkType).toUpperCase()}`,
    contribution: contextManaged
  }];

  let privacyContext = 0;
  const privacyContextReasons: Array<{ code: string; contribution: number }> = [];
  if (params.diagPrivacyRelay?.level) {
    privacyContext = mapLikelyLevelToScore(params.diagPrivacyRelay.level, params.diagPrivacyRelay.confidence ?? contextConfidence);
    privacyContextReasons.push({ code: 'PRIVACY_RELAY_DIAG_SIGNAL', contribution: privacyContext });
  } else if (networkType === 'hosting') {
    privacyContext = 0.4 * contextConfidence;
    privacyContextReasons.push({ code: 'PRIVACY_RELAY_HOSTING_SUPPORT', contribution: privacyContext });
  } else {
    privacyContext = 0.1;
    privacyContextReasons.push({ code: 'PRIVACY_RELAY_UNKNOWN_CONTEXT', contribution: privacyContext });
  }

  const egressSupport = params.mode === 'deep' && params.allowWebrtc && params.webrtcHint ? 0.4 : 0;
  const egressCapped = Math.min(egressSupport, 0.5);

  const integrityScore = clamp01((0.3 * dnsIntegrity) + (0.4 * transportIntegrity) + (0.2 * contextManaged) + (0.1 * egressCapped));

  const dualPathMediation = verifiedJson && portalVariant ? 0.8 : baselineOk && blockedVariant ? 0.6 : 0;
  const proxyHeaderHints = params.proxyMarkers.length ? Math.min(1, 0.5 + params.proxyMarkers.length * 0.1) : 0;
  const managedScore = clamp01((0.45 * contextManaged) + (0.35 * dualPathMediation) + (0.15 * proxyHeaderHints) + (0.05 * egressCapped));

  let privacyRelayScore = privacyContext;
  if (!params.diagPrivacyRelay?.level) {
    privacyRelayScore = clamp01(privacyContext + (params.proxyMarkers.length ? 0.15 : 0) + (dualPathMediation >= 0.6 ? 0.1 : 0) + (egressCapped * 0.25));
  }

  const managedReasons = rankReasons([
    ...managedContextReasons,
    ...(dualPathMediation ? [{ code: 'MANAGED_DUALPATH_MEDIATION_LIKELY', contribution: dualPathMediation }] : []),
    ...(proxyHeaderHints ? [{ code: 'MANAGED_PROXY_HEADER_HINTS', contribution: proxyHeaderHints }] : []),
    ...(egressCapped ? [{ code: 'MANAGED_WEBRTC_EGRESS_SUPPORT', contribution: egressCapped }] : [])
  ]);

  const integrityReasons = rankReasons([
    ...dnsReasons,
    ...transportReasons,
    ...managedContextReasons,
    ...(egressCapped ? [{ code: 'INTEGRITY_WEBRTC_SUPPORT', contribution: egressCapped }] : [])
  ]);

  const privacyReasons = rankReasons([
    ...privacyContextReasons,
    ...(params.proxyMarkers.length ? [{ code: 'PRIVACY_RELAY_PROXY_SUPPORT', contribution: 0.15 }] : []),
    ...(dualPathMediation >= 0.6 ? [{ code: 'PRIVACY_RELAY_DUALPATH_SUPPORT', contribution: 0.1 }] : []),
    ...(egressCapped ? [{ code: 'PRIVACY_RELAY_WEBRTC_SUPPORT', contribution: egressCapped * 0.25 }] : [])
  ]);

  return {
    integrity: {
      score: integrityScore,
      level: mapScoreToRiskLevel(integrityScore),
      reasons: integrityReasons
    },
    managed: {
      score: managedScore,
      level: mapScoreToRiskLevel(managedScore),
      reasons: managedReasons
    },
    privacyRelay: {
      score: clamp01(privacyRelayScore),
      level: mapScoreToRiskLevel(clamp01(privacyRelayScore)),
      reasons: privacyReasons
    }
  };
}

function bridgeIndicatorsFromScores(indicators: EdgeCheckReport['indicators'] | undefined, scores: EdgeCheckReport['scores']): EdgeCheckReport['indicators'] | undefined {
  if (!indicators) return indicators;
  indicators.managedNetworkLikely = {
    ...(indicators.managedNetworkLikely ?? { level: 'none', confidence: 0, reasonCodes: [] }),
    level: scores.managed.level,
    confidence: scores.managed.score,
    reasonCodes: scores.managed.reasons
  };
  indicators.privacyRelayLikely = {
    ...(indicators.privacyRelayLikely ?? { level: 'none', confidence: 0, reasonCodes: [] }),
    level: scores.privacyRelay.level,
    confidence: scores.privacyRelay.score,
    reasonCodes: scores.privacyRelay.reasons
  };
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
