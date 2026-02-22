# Self-hosting diagnostic endpoints

Reference deployables are intentionally minimal and open-core friendly:
- GET only (`/v1/ping`, `/healthz`)
- CORS allowlist via env/config
- No IP storage
- No telemetry upload

## Cloudflare Worker
1. `cd deploy/diag-cloudflare-worker`
2. Set `ALLOWED_ORIGINS` in `wrangler.toml` (comma-separated origins).
3. Deploy with `pnpm dlx wrangler deploy`.
4. Use `https://<worker-host>/v1/ping` as `diagEndpoint`.

## AWS Lambda + API Gateway + Terraform
1. `cd deploy/diag-aws-lambda/terraform`
2. `terraform init`
3. `terraform apply -var='allowed_origins=https://app.example.com'`
4. Output URL + `/v1/ping` is your `diagEndpoint`.

Terraform module includes API Gateway throttling defaults and CORS allowlist configuration.
