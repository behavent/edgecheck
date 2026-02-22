# Self-hosting diagnostic endpoints

## Cloudflare Worker
1. `cd deploy/diag-cloudflare-worker`
2. Configure `ALLOWED_ORIGINS` in worker env (comma-separated origins).
3. `pnpm dlx wrangler deploy`
4. Endpoint: `https://<worker>/v1/ping`

## AWS Lambda + Terraform
1. `cd deploy/diag-aws-lambda/terraform`
2. `terraform init`
3. `terraform apply -var='allowed_origins=https://app.example.com'`
4. Use API invoke URL + `/v1/ping`

## EdgeCheck config
```ts
await runEdgeCheck({
  canaryDomain: 'canary.behavent.io',
  diagEndpoint: 'https://your-diag.example/v1/ping'
});
```
