export interface Env { ALLOWED_ORIGINS?: string; }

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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get('origin');
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin, env) });

    if (url.pathname === '/healthz') return new Response('ok', { status: 200, headers: corsHeaders(origin, env) });
    if (url.pathname === '/v1/ping' && request.method === 'GET') {
      const nonce = url.searchParams.get('nonce');
      return Response.json({ ok: true, nonce, ts: Date.now() }, { headers: { ...corsHeaders(origin, env), 'X-EdgeCheck-Diag': 'v1' } });
    }
    return new Response('not found', { status: 404, headers: corsHeaders(origin, env) });
  }
};
