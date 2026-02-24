import { runEdgeCheck, type EdgeCheckConfig } from '@edgecheck/core';
import { NextResponse } from 'next/server';

function parseConnectivity(envValue: string | undefined): string[] {
  const raw = envValue ?? 'https://diag.behavent.io/v1/ping';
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
  // Format (CNAME-based): "a.canary.behavent.io=target1.example.com; b.canary.behavent.io=target2.example.com"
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

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const config = body as Partial<EdgeCheckConfig>;
    const fullConfig: EdgeCheckConfig = {
      canaryDomain: config.canaryDomain ?? process.env.NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN ?? 'canary.behavent.io',
      diagEndpoint: config.diagEndpoint ?? process.env.NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT ?? 'https://diag.behavent.io/v1/ping',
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

    const report = await runEdgeCheck(fullConfig);
    return NextResponse.json(report);
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message ?? 'EdgeCheck failed' }, { status: 500 });
  }
}
