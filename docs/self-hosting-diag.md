# Self-hosting diagnostic endpoints

Reference deployables are intentionally minimal and open-core friendly:
- GET/POST (`/v1/ping`) + `/healthz`
- CORS allowlist via env/config
- No raw IP in response payload
- No storage/telemetry upload

## Cloudflare Worker
1. `cd deploy/diag-cloudflare-worker`
2. Set `ALLOWED_ORIGINS` in `wrangler.toml` (comma-separated origins).
3. Deploy with `pnpm dlx wrangler deploy`.
4. Use `https://<worker-host>/v1/ping` as `diagEndpoint`.

Worker reads `request.cf` fields (`asn`, `asOrganization`, `country`, `region`, `city`) and applies shared file-based classifier rules.

## AWS Lambda + API Gateway + Terraform
1. `cd deploy/diag-aws-lambda/terraform`
2. `terraform init`
3. `terraform apply -var='allowed_origins=https://app.example.com'`
4. Output URL + `/v1/ping` is your `diagEndpoint`.

Lambda uses the same shared classifier package. Supply optional network metadata via trusted headers if available.

## Extending classifier data files

Classifier rules live in `packages/asn-classifier/data/`:

- `providers.hosting.json`
- `providers.residential.json`
- `providers.mobile.json`
- `providers.corporate.json`
- `providers.privacyRelay.json`

Rule shape supports:
- `asnIn`
- `orgContains` (case-insensitive substring)
- `orgRegex`
- `countryIn`
- `priority` (higher wins)

This model is community-extensible and deterministic. Prefer small, reviewable rule changes via pull request.
