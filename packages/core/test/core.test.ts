import { describe, expect, it, vi } from 'vitest';
import { classifyDualPathIntegrity, computeReportScores, parseWebrtcCandidate, runEdgeCheck } from '../src/index';

function dohResponse() {
  return { json: async () => ({ Status: 0, Answer: [{ name: 'x', type: 1, data: '1.1.1.1' }] }) };
}

describe('runEdgeCheck', () => {
  it('includes skipped probes when diagEndpoint missing', async () => {
    const fetchMock = vi.fn().mockResolvedValue(dohResponse());
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({ canaryDomain: 'canary.example' });
    expect(report.skipped.some((s) => s.probeId === 'captivePortal')).toBe(true);
    expect(report.probeSummary.some((p) => p.state === 'skipped')).toBe(true);

    vi.unstubAllGlobals();
  });

  it('parses optional diag extensions', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        redirected: false,
        url: 'https://diag.example/v1/ping',
        headers: new Headers({ 'content-type': 'application/json', via: 'proxy' }),
        text: async () => JSON.stringify({
          ok: true,
          edgecheck: {
            network: { asn: 64500, org: 'Example ISP', country: 'US', region: 'CA', city: 'Los Angeles' },
            classification: { networkType: 'hosting', confidence: 0.9, reasonCodes: ['ASN_HOSTING_PROVIDER'], matchedRuleIds: ['CF'] },
            privacyRelay: { level: 'medium', confidence: 0.8, reasonCodes: ['diag_signal'], matchedRuleIds: ['MULLVAD'] }
          }
        })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping' });
    expect(report.networkContext).toEqual({
      asn: 64500,
      org: 'Example ISP',
      country: 'US',
      region: 'CA',
      city: 'Los Angeles',
      networkType: 'hosting',
      confidence: 0.9,
      reasonCodes: ['ASN_HOSTING_PROVIDER'],
      sources: ['diagEndpoint']
    });
    expect(report.indicators?.privacyRelayLikely?.level).toBe('medium');
    expect(report.indicators?.managedNetworkLikely?.level).toBe('low');
    vi.unstubAllGlobals();
  });

  it('gates third-party connectivity URLs by default', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        ok: true,
        redirected: false,
        url,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({ ok: true })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({
      canaryDomain: 'canary.example',
      diagEndpoint: 'https://diag.example/v1/ping',
      connectivityUrls: ['https://diag.example/v1/ping', 'https://third.party/ping']
    });

    expect(report.probes.connectivity.details.checks.length).toBe(1);
    expect(report.skipped.some((s) => s.reason.includes('third-party URL not allowed'))).toBe(true);
    vi.unstubAllGlobals();
  });

  it('applies corporate gating in deep mode', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        ok: true,
        redirected: false,
        url,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({ ok: true, edgecheck: { network: { networkType: 'corporate' } } })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({
      canaryDomain: 'canary.example',
      diagEndpoint: 'https://diag.example/v1/ping',
      policy: { mode: 'deep', allowWebrtc: true, allowThirdPartyConnectivityUrls: true, disableOnCorporate: true },
      connectivityUrls: ['https://third.party/ping']
    });

    expect(report.policyApplied.gatedProbes.some((p) => p.probeId === 'webrtcEgress')).toBe(true);
    expect(report.probes.webrtcEgress.state).toBe('skipped');
    expect(report.policyApplied.gatedProbes.some((p) => p.probeId === 'dualPathIntegrity')).toBe(false);
    vi.unstubAllGlobals();
  });



  it('does not expose raw IP-like fields in network context', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        redirected: false,
        url: 'https://diag.example/v1/ping',
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({
          ok: true,
          edgecheck: {
            network: {
              asn: 64500,
              org: 'Example ISP',
              country: 'US',
              region: 'CA',
              city: 'Los Angeles',
              networkType: 'residential',
              confidence: 0.7,
              ip: '203.0.113.24',
              connectingIp: '203.0.113.24'
            }
          }
        })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping' });
    const contextKeys = Object.keys(report.networkContext ?? {});
    expect(contextKeys).not.toContain('ip');
    expect(contextKeys).not.toContain('connectingIp');
    expect(JSON.stringify(report)).not.toContain('203.0.113.24');

    vi.unstubAllGlobals();
  });


  it('omits matchedRuleIds unless debug enabled', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        redirected: false,
        url: 'https://diag.example/v1/ping',
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({
          ok: true,
          edgecheck: {
            network: { asn: 64500, org: 'Example ISP', country: 'US' },
            classification: { networkType: 'hosting', confidence: 0.9, reasonCodes: ['ASN_HOSTING_PROVIDER'], matchedRuleIds: ['CF'] },
            privacyRelay: { level: 'medium', confidence: 0.8, reasonCodes: ['diag_signal'], matchedRuleIds: ['MULLVAD'] }
          }
        })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const normal = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping' });
    expect(normal.networkContext?.matchedRuleIds).toBeUndefined();
    expect(normal.indicators?.privacyRelayLikely?.matchedRuleIds).toBeUndefined();

    const debug = await runEdgeCheck({
      canaryDomain: 'canary.example',
      diagEndpoint: 'https://diag.example/v1/ping',
      debug: { includeMatchedRuleIds: true }
    });
    expect(debug.networkContext?.matchedRuleIds).toEqual(['CF']);
    expect(debug.indicators?.privacyRelayLikely?.matchedRuleIds).toEqual(['MULLVAD']);
    vi.unstubAllGlobals();
  });

  it('detects QUIC downgrade and mDNS isolation in deep mode', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        ok: true,
        redirected: false,
        url,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({
          ok: true,
          edgecheck: {
            network: { networkType: 'residential', tlsVersion: 'TLSv1.2' }
          }
        })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);

    const perfMock = {
      getEntriesByName: vi.fn().mockReturnValue([{ nextHopProtocol: 'http/1.1' }])
    };
    vi.stubGlobal('performance', perfMock as any);

    const pcMock = vi.fn().mockImplementation(() => ({
      createDataChannel: vi.fn(),
      createOffer: vi.fn().mockResolvedValue({}),
      setLocalDescription: vi.fn().mockResolvedValue({}),
      close: vi.fn(),
      onicecandidate: null
    }));
    vi.stubGlobal('RTCPeerConnection', pcMock);

    const report = await runEdgeCheck({
      canaryDomain: 'canary.example',
      diagEndpoint: 'https://diag.example/v1/ping',
      policy: { mode: 'deep' }
    });

    expect(report.indicators?.quicDowngradeDetected?.detected).toBe(true);
    expect(report.indicators?.mDNSIsolationDetected?.detected).toBe(true);
    expect(report.probes.quic.details.nextHopProtocol).toBe('http/1.1');

    vi.unstubAllGlobals();
  });

  it('supports optional integration test against real diag', async () => {
    if (process.env.EDGECHK_INTEGRATION !== '1') return;
    const report = await runEdgeCheck({
      canaryDomain: 'canary.behavent.io',
      diagEndpoint: 'https://diag.behavent.io/v1/ping',
      runs: { diagPing: 1 }
    });
    expect(report.probes.captivePortal.details.headerMarkers).toBeDefined();
  });
});



describe('dualPathIntegrity', () => {
  it('generates high finding for mixed html and signed json behavior', () => {
    const findings = classifyDualPathIntegrity([
      {
        variant: 'A', method: 'GET', success: true, status: 200, redirected: false, hasDiagHeader: true, signatureVerified: true, latencyMs: 100, contentType: 'application/json', bodyShape: 'json-ok'
      },
      {
        variant: 'B', method: 'POST', success: true, status: 200, redirected: true, hasDiagHeader: false, signatureVerified: undefined, latencyMs: 120, contentType: 'text/html', bodyShape: 'html'
      }
    ]);
    expect(findings[0]?.level).toBe('high');
    expect(findings[0]?.reason).toContain('policy-based interception/traffic mediation likely');
  });

  it('gates variant C in safe corporate mode', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        ok: true,
        redirected: false,
        url,
        headers: new Headers({ 'content-type': 'application/json', 'X-EdgeCheck-Diag': 'v1' }),
        text: async () => JSON.stringify({ ok: true, nonce: 'n', ts: 't', edgecheck: { network: { networkType: 'corporate' } } })
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);
    const report = await runEdgeCheck({
      canaryDomain: 'canary.example',
      diagEndpoint: 'https://diag.example/v1/ping',
      dualPath: { variants: ['A', 'B', 'C'] },
      policy: { mode: 'safe', disableOnCorporate: true }
    });
    expect(report.probes.dualPathIntegrity.details.variants.some((v) => v.variant === 'C')).toBe(false);
    expect(report.policyApplied.gatedProbes.some((p) => p.probeId === 'dualPathIntegrity')).toBe(true);
    vi.unstubAllGlobals();
  });
});

describe('WebRTC helpers', () => {
  it('parses srflx candidate without exposing raw IP', () => {
    const parsed = parseWebrtcCandidate('candidate:0 1 UDP 2122252543 203.0.113.24 5000 typ srflx raddr 0.0.0.0 rport 0');
    expect(parsed.type).toBe('srflx');
    expect(parsed.addressHint).toBe('203.0.x.x');
    expect(parsed.addressHint).not.toContain('113.24');
  });

  it('detects mDNS isolation when no local candidates provided', () => {
    // This is tested via indicators in runEdgeCheck tests
  });
});


describe('4-layer scoring model', () => {
  it('computes expected layer-driven subscores and thresholds', () => {
    const scores = computeReportScores({
      dnsRecords: [
        { resolverId: 'cloudflare', query: 'canary.example', status: 0, ips: ['1.1.1.1'], ipv6: [], cnameChain: ['a.example'] },
        { resolverId: 'google', query: 'canary.example', status: 0, ips: ['2.2.2.2'], ipv6: [], cnameChain: ['b.example'] }
      ],
      nxResults: [
        { resolverId: 'cloudflare', query: 'x.canary.example', status: 3, ips: [], ipv6: [], cnameChain: [] },
        { resolverId: 'google', query: 'x.canary.example', status: 0, ips: ['1.1.1.1'], ipv6: [], cnameChain: [] }
      ],
      nxDomainHijackDetected: true,
      canaryMismatchDetected: true,
      networkContext: { networkType: 'corporate', confidence: 0.8 },
      diagPrivacyRelay: { level: 'medium', confidence: 0.7 },
      mode: 'deep',
      allowWebrtc: true,
      webrtcHint: '203.0.x.x',
      proxyMarkers: ['via'],
      dualPathVariants: [
        { variant: 'A', method: 'GET', success: true, redirected: false, hasDiagHeader: true, signatureVerified: true, latencyMs: 100, bodyShape: 'json-ok', contentType: 'application/json' },
        { variant: 'B', method: 'POST', success: true, redirected: true, hasDiagHeader: false, latencyMs: 120, bodyShape: 'html', contentType: 'text/html' }
      ],
      captivePortalDetails: { redirectChainLength: 1, headerMarkers: [], bodyShape: 'html' },
      diagSigningRequired: true
    });

    expect(scores.integrity.score).toBeCloseTo(0.796, 3);
    expect(scores.integrity.level).toBe('medium');
    expect(scores.managed.score).toBeCloseTo(0.519, 3);
    expect(scores.managed.level).toBe('low');
    expect(scores.privacyRelay.level).toBe('low');
  });

  it('dedupes reasons ordered by contribution', () => {
    const scores = computeReportScores({
      dnsRecords: [],
      nxResults: [],
      nxDomainHijackDetected: true,
      canaryMismatchDetected: true,
      networkContext: { networkType: 'unknown', confidence: 0 },
      diagPrivacyRelay: undefined,
      mode: 'safe',
      allowWebrtc: false,
      webrtcHint: undefined,
      proxyMarkers: [],
      dualPathVariants: [],
      captivePortalDetails: { redirectChainLength: 0, headerMarkers: [] },
      diagSigningRequired: false
    });
    expect(scores.integrity.reasons[0]).toBe('DNS_NXDOMAIN_HIJACK');
    expect(new Set(scores.integrity.reasons).size).toBe(scores.integrity.reasons.length);
  });

  it('overall level uses max of integrity and managed', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) return dohResponse();
      return {
        status: 200,
        ok: true,
        redirected: true,
        url,
        headers: new Headers({ 'content-type': 'text/html' }),
        text: async () => '<html>portal</html>'
      };
    });
    vi.stubGlobal('fetch', fetchMock as any);
    const report = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping' });
    const rank = { info: 0, none: 0, low: 1, medium: 2, high: 3 } as const;
    expect(rank[report.level]).toBe(Math.max(rank[report.scores.integrity.level], rank[report.scores.managed.level]));
    vi.unstubAllGlobals();
  });
});
