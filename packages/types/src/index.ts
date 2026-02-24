export type ResolverId = 'cloudflare' | 'google' | 'quad9';
export type SeverityLevel = 'info' | 'low' | 'medium' | 'high';
export type ProbeImpact = 'low' | 'medium';
export type EdgeCheckMode = 'safe' | 'deep';
export type NetworkType = 'residential' | 'mobile' | 'hosting' | 'corporate' | 'unknown';
export type LikelyLevel = 'none' | 'low' | 'medium' | 'high';

export interface CanaryExpectation {
  name: string;
  /**
   * Expected CNAME targets for this canary hostname.
   * When set, canary checks compare against the observed cnameChain.
   */
  expectedCNAME?: string[];
  /**
   * Legacy support: expected A/AAAA answers. If expectedCNAME is not set,
   * checks fall back to comparing A/AAAA sets.
   */
  expectedA?: string[];
  expectedAAAA?: string[];
}

export interface EdgeCheckConfig {
  canaryDomain: string;
  diagEndpoint?: string;
  expectedCanaries?: CanaryExpectation[];
  connectivityUrls?: string[];
  dohResolvers?: ResolverId[];
  includeQuad9?: boolean;
  timeoutsMs?: { doh?: number; fetch?: number };
  runs?: { diagPing?: number };
  policy?: {
    mode?: EdgeCheckMode;
    disableOnCorporate?: boolean;
    allowWebrtc?: boolean;
    allowThirdPartyConnectivityUrls?: boolean;
  };
  webrtc?: {
    enabled?: boolean;
    stunUrls?: string[];
    timeoutMs?: number;
  };
  diagSigning?: {
    enabled?: boolean;
    verificationKey?: string;
  };
  dualPath?: {
    enabled?: boolean;
    variants?: Array<'A' | 'B' | 'C'>;
    timeoutMs?: number;
  };
  debug?: {
    includeMatchedRuleIds?: boolean;
  };
}

export interface DnsAnswer {
  name: string;
  type: number;
  TTL?: number;
  data: string;
}

export interface DnsQuestion {
  name: string;
  type: number;
}

export interface DnsWireJson {
  Status: number;
  Answer?: DnsAnswer[];
  Comment?: string;
}

export interface DnsProbeResult {
  resolverId: ResolverId;
  query: string;
  status: number;
  ips: string[];
  ipv6: string[];
  cnameChain: string[];
  ttl?: number;
  raw?: unknown;
}

export interface ProbeTiming {
  probe: string;
  durationMs: number;
}

export interface Finding {
  category: 'dns' | 'portal' | 'proxy' | 'connectivity' | 'stability' | 'transport-integrity';
  level: SeverityLevel;
  confidence: number;
  reason: string;
  evidence?: object;
  recommendedActions: string[];
}

export interface NetworkContext {
  asn?: number;
  org?: string;
  country?: string;
  region?: string;
  city?: string;
  networkType?: NetworkType;
  confidence?: number;
  reasonCodes?: string[];
  matchedRuleIds?: string[];
  sources?: string[];
}

export interface NetworkClassification {
  networkType: NetworkType;
  confidence: number;
  reasonCodes: string[];
  matchedRuleIds?: string[];
}

export interface CaptivePortalEvidence {
  status?: number;
  redirectChainLength: number;
  finalOrigin?: string;
  contentType?: string | null;
  headerMarkers: string[];
  bodyShape?: 'json-ok' | 'html' | 'unexpected' | 'empty';
  portalKeywords?: string[];
  diagOk?: boolean;
  nonce?: string;
  ts?: string;
  diagNetworkContext?: NetworkContext;
  diagPrivacyRelay?: {
    level?: LikelyLevel;
    confidence?: number;
    reasonCodes?: string[];
    matchedRuleIds?: string[];
  };
  diagClassification?: NetworkClassification;
}

export interface ProbeStatus<T = Record<string, unknown>> {
  state: 'ok' | 'warning' | 'error' | 'skipped';
  details: T;
}

export interface ConnectivityResult {
  url: string;
  result: 'ok' | 'dns-like-failure' | 'tls-like-failure' | 'http-blocked' | 'timeout' | 'unknown';
  status?: number;
  error?: string;
}

export interface ProbeSummaryItem {
  probeId: string;
  state: 'ok' | 'warning' | 'error' | 'skipped';
  reason: string;
}

export interface SkippedProbe {
  probeId: string;
  reason: string;
}

export interface PolicyApplied {
  disableOnCorporate: boolean;
  allowWebrtc: boolean;
  allowThirdPartyConnectivityUrls: boolean;
  gatedProbes: Array<{ probeId: string; reason: string }>;
}

export interface EdgeCheckReport {
  level: SeverityLevel;
  summary: string;
  confidence: number;
  mode: EdgeCheckMode;
  policyApplied: PolicyApplied;
  networkContext?: NetworkContext;
  indicators?: {
    managedNetworkLikely?: {
      level: LikelyLevel;
      confidence: number;
      reasonCodes: string[];
      matchedRuleIds?: string[];
    };
    privacyRelayLikely?: {
      level: LikelyLevel;
      confidence: number;
      reasonCodes: string[];
      matchedRuleIds?: string[];
    };
    webrtcEgressMismatch?: {
      detected: boolean;
      confidence: number;
      details?: { diagHint?: string; webrtcHint?: string };
    };
  };
  findings: Finding[];
  probeSummary: ProbeSummaryItem[];
  skipped: SkippedProbe[];
  limitations: string[];
  recommendedActions: string[];
  timings: ProbeTiming[];
  probes: {
    dns: ProbeStatus<{ records: DnsProbeResult[] }>;
    nxDomainHijack: ProbeStatus<{ suspiciousResolvers: ResolverId[]; testDomain: string }>;
    canaries: ProbeStatus<{ checked: string[]; mismatches: string[] }>;
    captivePortal: ProbeStatus<CaptivePortalEvidence>;
    connectivity: ProbeStatus<{ checks: ConnectivityResult[] }>;
    proxyHeuristics: ProbeStatus<{ markers: string[] }>;
    stability: ProbeStatus<{ samplesMs: number[]; jitterMs: number; varianceMs: number; averageMs: number }>;
    webrtcEgress: ProbeStatus<{ srflxCandidateCount: number; hint?: string }>;
    dualPathIntegrity: ProbeStatus<{ variants: DualPathVariantOutcome[] }>;
  };
}

export interface DualPathVariantOutcome {
  variant: 'A' | 'B' | 'C';
  method: 'GET' | 'POST';
  success: boolean;
  status?: number;
  redirected: boolean;
  finalOrigin?: string;
  contentType?: string | null;
  hasDiagHeader: boolean;
  signatureVerified?: boolean;
  latencyMs: number;
  bodyShape?: 'json-ok' | 'html' | 'unexpected' | 'empty';
  error?: string;
}

export interface ProbeDefinition {
  probeId: string;
  impact: ProbeImpact;
  requiresDeepMode: boolean;
  requiresWebrtcAllowed: boolean;
  mayContactThirdParties: boolean;
}
