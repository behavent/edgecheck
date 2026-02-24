import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { createPrivateKey, sign as signRaw } from 'node:crypto';
import { classifyNetwork, classifyPrivacyRelay } from '@edgecheck/asn-classifier';

const secHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
};

function canonical(params: { nonce: string; ts: string; path: string; host: string; method: string; variant: string }) {
  return `edgecheck:v1|nonce=${params.nonce}|ts=${params.ts}|path=${params.path}|host=${params.host}|method=${params.method}|variant=${params.variant}`;
}

function sign(canonicalValue: string): string | undefined {
  const keyB64 = process.env.DIAG_SIGNING_PRIVATE_KEY_B64;
  if (!keyB64) return undefined;
  const key = createPrivateKey({ key: Buffer.from(keyB64, 'base64'), format: 'der', type: 'pkcs8' });
  return signRaw(null, Buffer.from(canonicalValue), key).toString('base64');
}

function toNullable(value: string | undefined): string | null {
  return value && value.trim() ? value : null;
}

function toAsn(value: string | undefined): number | null {
  if (!value) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export const handler = async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> => {
  const allowed = (process.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const origin = event.headers.origin;
  const allowOrigin = origin && allowed.includes(origin) ? origin : 'null';
  const headers = {
    ...secHeaders,
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,X-EdgeCheck-Probe',
    Vary: 'Origin'
  };

  if (event.requestContext.http.method === 'OPTIONS') return { statusCode: 204, headers };
  if (event.rawPath === '/healthz') return { statusCode: 200, headers, body: 'ok' };
  if (event.rawPath === '/v1/ping' && (event.requestContext.http.method === 'GET' || event.requestContext.http.method === 'POST')) {
    const body = event.requestContext.http.method === 'POST' ? JSON.parse(event.body ?? '{}') : {};
    const nonce = event.queryStringParameters?.nonce ?? body?.nonce ?? null;
    const variant = (event.queryStringParameters?.variant ?? body?.t ?? 'a').toString().toLowerCase();
    const method = event.requestContext.http.method.toUpperCase();
    const ts = new Date().toISOString();

    const asn = toAsn(event.headers['x-edgecheck-asn']);
    const org = toNullable(event.headers['x-edgecheck-org']);
    const country = toNullable(event.headers['cloudfront-viewer-country'] ?? event.headers['x-edgecheck-country']);
    const region = toNullable(event.headers['x-edgecheck-region']);
    const city = toNullable(event.headers['x-edgecheck-city']);
    const classification = classifyNetwork({ asn, org, country });
    const privacyRelay = classifyPrivacyRelay({ asn, org, country }, { networkType: classification.networkType });

    const diag: Record<string, unknown> = { variant, method };
    if (typeof nonce === 'string') {
      const sig = sign(canonical({
        nonce,
        ts,
        path: event.rawPath,
        host: event.requestContext.domainName,
        method,
        variant
      }));
      if (sig) diag.signature = sig;
    }
    return {
      statusCode: 200,
      headers: { ...headers, 'Content-Type': 'application/json', 'X-EdgeCheck-Diag': 'v1', 'X-EdgeCheck-Variant': variant },
      body: JSON.stringify({
        ok: true,
        nonce,
        ts,
        edgecheck: {
          network: { asn, org, country, region, city },
          classification,
          privacyRelay,
          diag
        }
      })
    };
  }
  return { statusCode: 404, headers, body: 'not found' };
};
