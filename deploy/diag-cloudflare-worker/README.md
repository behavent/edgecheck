# EdgeCheck diag endpoint (Cloudflare Worker)

Minimal Worker that responds to EdgeCheck’s diag probe: GET `/v1/ping` returns JSON with `"ok": true` plus optional privacy-safe network metadata derived from Cloudflare `request.cf` (ASN/org/location) plus file-based classifier output so the probe reports a healthy endpoint (no redirect, no HTML, `bodyShape: 'json-ok'`).

## Deploy

1. **Install Wrangler** (if needed):
   ```bash
   pnpm add -D wrangler
   # or: pnpm dlx wrangler --version
   ```

2. **Log in to Cloudflare**:
   ```bash
   pnpm wrangler login
   ```

3. **Configure** `wrangler.toml`:
   - Set `ALLOWED_ORIGINS` to the origins that may call this from the browser (comma-separated), or leave empty for server-only use (e.g. Next.js API route). Example: `ALLOWED_ORIGINS = "https://yourapp.com,https://localhost:3000"`

4. **Deploy**:
   ```bash
   cd deploy/diag-cloudflare-worker
   pnpm wrangler deploy
   ```

   You’ll get a URL like `https://edgecheck-diag.<your-subdomain>.workers.dev`. Use `https://<that-host>/v1/ping` as `diagEndpoint` in EdgeCheck.

## Custom domain (e.g. diag.example.com)

1. In **Cloudflare Dashboard** → **Workers & Pages** → open **edgecheck-diag** → **Settings** → **Domains & Routes**.
2. **Add** a route: e.g. `diag.example.com/*` and assign the worker.
3. Ensure the zone for your chosen domain is on Cloudflare so the route is valid.
4. Use `https://diag.example.com/v1/ping` as `diagEndpoint`.

## Endpoints

| Path        | Method | Response |
|------------|--------|----------|
| `/v1/ping` | GET    | `{"ok":true,"nonce":"…","ts":"…","edgecheck":{"network":{...},"classification":{...},"privacyRelay":{...}}}` and `X-EdgeCheck-Diag: v1` header. |
| `/healthz` | GET    | Plain text `ok` — optional health check. |

Query params `nonce` and `cb` from the client are accepted; `nonce` is echoed in the JSON body.

## EdgeCheck config

```ts
await runEdgeCheck({
  canaryDomain: 'canary.example.com',
  diagEndpoint: 'https://diag.example.com/v1/ping'  // or your workers.dev URL
});
```


## Network metadata (heuristic, optional)

`/v1/ping` may include:

- `edgecheck.network.asn`
- `edgecheck.network.org`
- `edgecheck.network.country` (ISO country code)
- `edgecheck.network.region`
- `edgecheck.network.city`
- `edgecheck.classification.networkType` (`residential` | `mobile` | `hosting` | `corporate` | `unknown`)
- `edgecheck.classification.confidence` (`0..1`)
- `edgecheck.classification.reasonCodes`
- `edgecheck.privacyRelay.level/confidence/reasonCodes`

Classification is best-effort from `request.cf` metadata and versioned org/ASN keyword rules (`packages/asn-classifier/data`). It is informational only and **must not** be treated as definitive attribution.

Privacy: the worker intentionally does **not** return client IP headers (for example `CF-Connecting-IP`) or any raw IP in the JSON payload.
