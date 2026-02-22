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
  TC?: boolean;
  RD?: boolean;
  RA?: boolean;
  AD?: boolean;
  CD?: boolean;
  Question?: DnsQuestion[];
  Answer?: DnsAnswer[];
  Authority?: DnsAnswer[];
  Comment?: string;
}

export interface DnsProbeResult {
  resolverId: ResolverId;
  query: string;
  type: 'A' | 'AAAA';
  status: number;
  ips: string[];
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
  evidence?: Record<string, unknown>;
  recommendedActions: string[];
}

export interface CaptivePortalEvidence {
  status?: number;
  redirected: boolean;
  finalUrl?: string;
  contentType?: string | null;
  headerMarkers: string[];
  bodyShape?: 'json-ok' | 'html' | 'unexpected' | 'empty';
}

export interface ProbeStatus<T = Record<string, unknown>> {
  state: 'ok' | 'warning' | 'error' | 'skipped';
  details: T;
}

export interface ConnectivityResult {
  url: string;
  result: 'ok' | 'dns-like-failure' | 'tls-like-failure' | 'blocked' | 'timeout' | 'unknown';
  status?: number;
  error?: string;
}

export interface EdgeCheckReport {
  overallLevel: SeverityLevel;
  findings: Finding[];
  limitations: string[];
  timings: ProbeTiming[];
  probes: {
    dns: ProbeStatus<{ records: DnsProbeResult[] }>;
    nxDomainHijack: ProbeStatus<{ suspiciousResolvers: ResolverId[]; testDomain: string }>;
    canaries: ProbeStatus<{ checked: string[]; mismatches: string[] }>;
    captivePortal: ProbeStatus<CaptivePortalEvidence>;
    connectivity: ProbeStatus<{ checks: ConnectivityResult[] }>;
    proxyHeuristics: ProbeStatus<{ markers: string[] }>;
    stability: ProbeStatus<{ samplesMs: number[]; jitterMs: number; varianceMs: number }>;
  };
}
