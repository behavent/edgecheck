import { classifyNetwork, classifyPrivacyRelay } from '@edgecheck/asn-classifier';

export interface Env {
  ALLOWED_ORIGINS?: string;
  DIAG_SIGNING_PRIVATE_KEY_B64?: string;
}

// Headers injected by known security services / proxies.
// The Cloudflare Worker sees these from the incoming request.
const SECURITY_HEADER_MAP: Record<string, string> = {
  'cf-warp-tag': 'Cloudflare WARP',
  'x-zscaler-via': 'Zscaler',
  'x-netskope-via': 'Netskope',
  'cupi': 'Cisco Umbrella',
  'x-bluecoat-via': 'Symantec/Broadcom Proxy',
  'x-gpcs': 'Palo Alto GlobalProtect',
  'x-pan-flow': 'Palo Alto GlobalProtect',
  'via': 'Generic Proxy',
  'x-forwarded-for': 'Generic Proxy',
  'x-cache': 'CDN/Proxy Cache',
};

const corsHeaders = (origin: string | null, env: Env) => {
  const allowed = (env.ALLOWED_ORIGINS ?? '').split(',').map((v) => v.trim()).filter(Boolean);
  const allowOrigin = origin && allowed.includes(origin) ? origin : 'null';
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,X-EdgeCheck-Probe',
    Vary: 'Origin'
  };
};

function toNullableString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function detectSecurityHeaders(request: Request): Array<{ header: string; service: string }> {
  const detected: Array<{ header: string; service: string }> = [];
  for (const [header, service] of Object.entries(SECURITY_HEADER_MAP)) {
    if (request.headers.has(header)) {
      detected.push({ header, service });
    }
  }
  return detected;
}

function buildNetworkPayload(request: Request) {
  const cf = request.cf ?? {};
  const asn = typeof cf.asn === 'number' ? cf.asn : null;
  const org = toNullableString(cf.asOrganization);
  const country = toNullableString(cf.country);
  const region = toNullableString(cf.region);
  const city = toNullableString(cf.city);
  const tlsVersion = toNullableString(cf.tlsVersion);
  const tlsCipher = toNullableString(cf.tlsCipher);

  const classification = classifyNetwork({ asn, org, country });
  const privacyRelay = classifyPrivacyRelay({ asn, org, country }, { networkType: classification.networkType });
  const detectedHeaders = detectSecurityHeaders(request);

  return {
    network: { asn, org, country, region, city, tlsVersion, tlsCipher },
    classification,
    privacyRelay,
    ...(detectedHeaders.length > 0 ? { detectedHeaders } : {})
  };
}

function canonical(params: { nonce: string; ts: string; path: string; host: string; method: string; variant: string }) {
  return `edgecheck:v1|nonce=${params.nonce}|ts=${params.ts}|path=${params.path}|host=${params.host}|method=${params.method}|variant=${params.variant}`;
}

async function sign(canonicalValue: string, privateKeyB64?: string): Promise<string | undefined> {
  if (!privateKeyB64) return undefined;
  const keyBytes = Uint8Array.from(atob(privateKeyB64), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'Ed25519' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, new TextEncoder().encode(canonicalValue));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get('origin');
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin, env) });

    if (url.pathname === '/healthz') return new Response('ok', { status: 200, headers: corsHeaders(origin, env) });
    if (url.pathname === '/v1/ping' && (request.method === 'GET' || request.method === 'POST')) {
      const body: any = request.method === 'POST' ? await request.clone().json().catch(() => ({})) : {};
      const nonce = typeof url.searchParams.get('nonce') === 'string' ? url.searchParams.get('nonce') : body?.nonce;
      const variant = (url.searchParams.get('variant') ?? body?.t ?? 'a').toString().toLowerCase();
      const ts = new Date().toISOString();
      const network = buildNetworkPayload(request);
      const responseBody: any = {
        ok: true,
        nonce: typeof nonce === 'string' ? nonce : null,
        ts,
        edgecheck: {
          ...network,
          diag: {
            variant,
            method: request.method.toUpperCase()
          }
        }
      };
      if (typeof nonce === 'string') {
        const sig = await sign(canonical({ nonce, ts, path: url.pathname, host: url.host, method: request.method.toUpperCase(), variant }), env.DIAG_SIGNING_PRIVATE_KEY_B64);
        if (sig) responseBody.edgecheck.diag.signature = sig;
      }
      return Response.json(responseBody, {
        headers: { ...corsHeaders(origin, env), 'X-EdgeCheck-Diag': 'v1', 'X-EdgeCheck-Variant': variant }
      });
    }
    return new Response('not found', { status: 404, headers: corsHeaders(origin, env) });
  }
};
