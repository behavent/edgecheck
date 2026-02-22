import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';

const secHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
};

export const handler = async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> => {
  const allowed = (process.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const origin = event.headers.origin;
  const allowOrigin = origin && allowed.includes(origin) ? origin : 'null';
  const headers = {
    ...secHeaders,
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    Vary: 'Origin'
  };

  if (event.requestContext.http.method === 'OPTIONS') return { statusCode: 204, headers };
  if (event.rawPath === '/healthz') return { statusCode: 200, headers, body: 'ok' };
  if (event.rawPath === '/v1/ping') {
    return {
      statusCode: 200,
      headers: { ...headers, 'Content-Type': 'application/json', 'X-EdgeCheck-Diag': 'v1' },
      body: JSON.stringify({ ok: true, nonce: event.queryStringParameters?.nonce ?? null, ts: Date.now() })
    };
  }
  return { statusCode: 404, headers, body: 'not found' };
};
