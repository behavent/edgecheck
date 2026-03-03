import { runEdgeCheck, type EdgeCheckConfig } from '@edgecheck/core';
import { NextResponse } from 'next/server';

function parseConnectivity(envValue: string | undefined): string[] {
  const raw = envValue ?? 'https://diag.example.com/v1/ping';
  return raw.split(',').map((v) => v.trim()).filter(Boolean);
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value == null) return fallback;
  return value.toLowerCase() === 'true';
}

function parseVariants(value: string | undefined): Array<'A' | 'B' | 'C'> {
  const raw = (value ?? 'A,B').split(',').map((v) => v.trim().toUpperCase());
  const out = raw.filter((v): v is 'A' | 'B' | 'C' => v === 'A' || v === 'B' || v === 'C');
  return out.length ? out : ['A', 'B'];
}

function parseExpectedCanaries(envValue: string | undefined): EdgeCheckConfig['expectedCanaries'] {
  // Format (CNAME-based): "a.canary.example.com=target1.example.com; b.canary.example.com=target2.example.com"
  if (!envValue) return undefined;
  const items = envValue.split(';').map((v) => v.trim()).filter(Boolean);
  if (!items.length) return undefined;
  const out: NonNullable<EdgeCheckConfig['expectedCanaries']> = [];
  for (const item of items) {
    const [namePart, targetsPart] = item.split('=');
    const name = namePart?.trim();
    if (!name || !targetsPart) continue;
    const targets = targetsPart.split(',').map((t) => t.trim()).filter(Boolean);
    if (!targets.length) continue;
    out.push({ name, expectedCNAME: targets });
  }
  return out.length ? out : undefined;
}

function deriveVpnInfo(report: any): { vpnOrProxySuspected: boolean; vpnOrProxyVariant?: string } {
  const proxyHeadersDetected =
    report.probes.proxyHeuristics.state !== 'ok' &&
    report.probes.proxyHeuristics.state !== 'skipped';

  const privacyRelayLikely =
    (report.indicators?.privacyRelayLikely?.level ?? 'none') !== 'none';

  let vpnOrProxySuspected = proxyHeadersDetected || privacyRelayLikely;
  let vpnOrProxyVariant: string | undefined;

  // Prefer explicit diag privacy-relay classification when present
  const diagPrivacyRelay: any = (report.probes.captivePortal.details as any)?.diagPrivacyRelay;

  if (diagPrivacyRelay) {
    const reasonCodes: string[] = Array.isArray(diagPrivacyRelay.reasonCodes) ? diagPrivacyRelay.reasonCodes : [];
    const matchedRuleIds: string[] = Array.isArray(diagPrivacyRelay.matchedRuleIds) ? diagPrivacyRelay.matchedRuleIds : [];

    if (reasonCodes.includes('ASN_CLOUDFLARE_WARP') || matchedRuleIds.includes('CLOUDFLARE_WARP')) {
      vpnOrProxyVariant = 'Cloudflare WARP';
      vpnOrProxySuspected = true;
    }
  }

  // Heuristic fallback for possible VPN/relay infrastructure even if diag privacy-relay hasn't flagged it yet.
  if (!vpnOrProxySuspected) {
    const org = (report.networkContext?.org ?? '') as string;
    const orgLc = org.toLowerCase();

    // Packethub S.A is used for VPN/relay hosting; treat it as a generic VPN/proxy signal
    // without asserting a specific commercial VPN brand.
    if (orgLc.includes('packethub')) {
      vpnOrProxySuspected = true;
      // Keep variant undefined so the UI shows a generic "Yes" rather than naming a provider.
    }
  }

  return { vpnOrProxySuspected, vpnOrProxyVariant };
}

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const config = body as Partial<EdgeCheckConfig>;
    const fullConfig: EdgeCheckConfig = {
      canaryDomain: config.canaryDomain ?? process.env.NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN ?? 'canary.example.com',
      diagEndpoint: config.diagEndpoint ?? process.env.NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT ?? 'https://diag.example.com/v1/ping',
      connectivityUrls: config.connectivityUrls?.length
        ? config.connectivityUrls
        : parseConnectivity(process.env.NEXT_PUBLIC_EDGECHK_CONNECTIVITY_URLS),
      expectedCanaries: config.expectedCanaries ?? parseExpectedCanaries(process.env.NEXT_PUBLIC_EDGECHK_EXPECTED_CANARIES),
      dohResolvers: config.dohResolvers,
      includeQuad9: config.includeQuad9,
      timeoutsMs: config.timeoutsMs,
      runs: config.runs,
      policy: {
        mode: config.policy?.mode ?? (process.env.NEXT_PUBLIC_EDGECHK_MODE === 'deep' ? 'deep' : 'safe'),
        allowWebrtc: config.policy?.allowWebrtc ?? parseBoolean(process.env.NEXT_PUBLIC_EDGECHK_ALLOW_WEBRTC, false),
        allowThirdPartyConnectivityUrls:
          config.policy?.allowThirdPartyConnectivityUrls ?? parseBoolean(process.env.NEXT_PUBLIC_EDGECHK_ALLOW_THIRD_PARTY, false),
        disableOnCorporate: config.policy?.disableOnCorporate ?? true
      },
      dualPath: {
        enabled: config.dualPath?.enabled ?? parseBoolean(process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_ENABLED, true),
        variants: config.dualPath?.variants?.length ? config.dualPath.variants : parseVariants(process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_VARIANTS)
      },
      webrtc: {
        enabled: config.webrtc?.enabled,
        stunUrls: config.webrtc?.stunUrls,
        timeoutMs: config.webrtc?.timeoutMs
      }
    };

    const report = await runEdgeCheck(fullConfig) as any;
    const { vpnOrProxySuspected, vpnOrProxyVariant } = deriveVpnInfo(report);

    const friendly = {
      summary: report.friendly?.summary ?? report.summary,
      groups: report.friendly?.groups ?? [],
      ...report.friendly,
      vpnOrProxySuspected,
      ...(vpnOrProxyVariant ? { vpnOrProxyVariant } : {})
    };

    return NextResponse.json({ ...report, friendly });
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message ?? 'EdgeCheck failed' }, { status: 500 });
  }
}
