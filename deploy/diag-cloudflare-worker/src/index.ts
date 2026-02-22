export interface Env {
  ALLOWED_ORIGINS?: string;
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

const HOSTING_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'gcp', 'microsoft', 'azure', 'digitalocean', 'linode', 'ovh', 'hetzner', 'oracle cloud', 'vultr', 'cloudflare'
];
const MOBILE_KEYWORDS = [
  'wireless', 'mobile', 'cellular', 'verizon', 't-mobile', 'tmobile', 'at&t', 'vodafone', 'orange', 'telefonica', 'airtel', 'jio'
];
const RESIDENTIAL_KEYWORDS = [
  'comcast', 'xfinity', 'spectrum', 'charter', 'cox', 'centurylink', 'bell', 'rogers', 'shaw', 'telus', 'isp'
];
const CORPORATE_PROXY_KEYWORDS = ['netskope', 'zscaler', 'fortinet', 'palo alto'];

const corsHeaders = (origin: string | null, env: Env) => {
  const allowed = (env.ALLOWED_ORIGINS ?? '').split(',').map((v) => v.trim()).filter(Boolean);
  const allowOrigin = origin && allowed.includes(origin) ? origin : 'null';
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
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

  return {
    asn,
    org,
    country,
    region,
    city,
    networkType,
    confidence
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get('origin');
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin, env) });

    if (url.pathname === '/healthz') return new Response('ok', { status: 200, headers: corsHeaders(origin, env) });
    if (url.pathname === '/v1/ping' && request.method === 'GET') {
      const nonce = url.searchParams.get('nonce');
      const network = buildNetworkPayload(request);
      return Response.json(
        {
          ok: true,
          nonce,
          ts: new Date().toISOString(),
          edgecheck: {
            network
          }
        },
        { headers: { ...corsHeaders(origin, env), 'X-EdgeCheck-Diag': 'v1' } }
      );
    }
    return new Response('not found', { status: 404, headers: corsHeaders(origin, env) });
  }
};
