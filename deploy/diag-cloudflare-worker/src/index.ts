export interface Env {
  ALLOWED_ORIGINS?: string;
  DIAG_SIGNING_PRIVATE_KEY_B64?: string;
}

type NetworkType = 'residential' | 'mobile' | 'hosting' | 'corporate' | 'unknown';

type NetworkPayload = {
  asn: number | null;
  org: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  networkType: NetworkType;
  confidence: number;
};

const HOSTING_KEYWORDS = ['amazon', 'aws', 'google cloud', 'gcp', 'microsoft', 'azure', 'digitalocean', 'linode', 'ovh', 'hetzner', 'oracle cloud', 'vultr', 'cloudflare'];
const MOBILE_KEYWORDS = ['wireless', 'mobile', 'cellular', 'verizon', 't-mobile', 'tmobile', 'at&t', 'vodafone', 'orange', 'telefonica', 'airtel', 'jio'];
const RESIDENTIAL_KEYWORDS = ['comcast', 'xfinity', 'spectrum', 'charter', 'cox', 'centurylink', 'bell', 'rogers', 'shaw', 'telus', 'isp'];
const CORPORATE_PROXY_KEYWORDS = ['netskope', 'zscaler', 'fortinet', 'palo alto'];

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

function includesAny(value: string, keywords: string[]): boolean {
  return keywords.some((keyword) => value.includes(keyword));
}

function classifyNetwork(org: string | null, asn: number | null): Pick<NetworkPayload, 'networkType' | 'confidence'> {
  const haystack = `${org ?? ''} as${asn ?? ''}`.toLowerCase();
  if (includesAny(haystack, HOSTING_KEYWORDS)) return { networkType: 'hosting', confidence: 0.7 };
  if (includesAny(haystack, MOBILE_KEYWORDS)) return { networkType: 'mobile', confidence: 0.7 };
  if (includesAny(haystack, RESIDENTIAL_KEYWORDS)) return { networkType: 'residential', confidence: 0.7 };
  if (includesAny(haystack, CORPORATE_PROXY_KEYWORDS)) return { networkType: 'corporate', confidence: 0.5 };
  return { networkType: 'unknown', confidence: 0.3 };
}

function toNullableString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function buildNetworkPayload(request: Request): NetworkPayload {
  const cf = request.cf ?? {};
  const asn = typeof cf.asn === 'number' ? cf.asn : null;
  const org = toNullableString(cf.asOrganization);
  const country = toNullableString(cf.country);
  const region = toNullableString(cf.region);
  const city = toNullableString(cf.city);
  const { networkType, confidence } = classifyNetwork(org, asn);
  return { asn, org, country, region, city, networkType, confidence };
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
      const body = request.method === 'POST' ? await request.clone().json().catch(() => ({})) : {};
      const nonce = typeof url.searchParams.get('nonce') === 'string' ? url.searchParams.get('nonce') : body?.nonce;
      const variant = (url.searchParams.get('variant') ?? body?.t ?? 'a').toString().toLowerCase();
      const ts = new Date().toISOString();
      const network = buildNetworkPayload(request);
      const responseBody: any = {
        ok: true,
        nonce: typeof nonce === 'string' ? nonce : null,
        ts,
        edgecheck: {
          network,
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
