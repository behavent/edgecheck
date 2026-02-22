export type ResolverId = 'cloudflare' | 'google' | 'quad9';
export type SeverityLevel = 'info' | 'low' | 'medium' | 'high';

export interface CanaryExpectation {
  name: string;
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
  category: 'dns' | 'portal' | 'proxy' | 'connectivity' | 'stability';
  level: SeverityLevel;
  confidence: number;
  reason: string;
  evidence?: object;
  recommendedActions: string[];
}

export interface CaptivePortalEvidence {
  status?: number;
  redirectChainLength: number;
  finalOrigin?: string;
  contentType?: string | null;
  headerMarkers: string[];
  bodyShape?: 'json-ok' | 'html' | 'unexpected' | 'empty';
  portalKeywords?: string[];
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

export interface EdgeCheckReport {
  level: SeverityLevel;
  summary: string;
  confidence: number;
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
  };
}
