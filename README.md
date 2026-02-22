# edgecheck

Browser-safe network integrity probe monorepo (Apache-2.0).

## What it is
- Client-side probing toolkit for possible DNS, captive portal, proxy, and connectivity anomalies.
- Heuristic and non-invasive checks using browser-safe APIs only.

## What it is not
- Not packet capture, not privileged host inspection, and not telemetry ingestion.
- Not a guarantee of compromise detection.

## Packages
- `@edgecheck/types`
- `@edgecheck/doh`
- `@edgecheck/dns-anomaly`
- `@edgecheck/captive-portal`
- `@edgecheck/proxy-heuristics`
- `@edgecheck/scoring`
- `@edgecheck/core`

## Install
```bash
pnpm install
```

## Usage
```ts
import { runEdgeCheck } from '@edgecheck/core';

const report = await runEdgeCheck({
  canaryDomain: 'canary.behavent.io',
  diagEndpoint: 'https://diag.behavent.io/v1/ping',
  connectivityUrls: ['https://diag.behavent.io/v1/ping'],
  includeQuad9: false
});
```

## Demo
```bash
node scripts/setup-demo.mjs
cd examples/nextjs && pnpm dev
```

Environment variables:
- `NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN`
- `NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT`
- `NEXT_PUBLIC_EDGECHK_CONNECTIVITY_URLS` (comma-separated)

If `diagEndpoint` is omitted, portal/proxy/connectivity/stability probes are explicitly marked as skipped.
