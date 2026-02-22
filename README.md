# edgecheck

Browser-safe network integrity probe monorepo (Apache-2.0).

## What it is
- Client-side probing toolkit to detect **possible** DNS/portal/proxy anomalies.
- Heuristic, non-invasive checks using browser-safe APIs only.

## What it is not
- Not packet capture, not privileged host inspection, not telemetry ingestion.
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
  dohResolvers: ['cloudflare', 'google']
});
```

If `diagEndpoint` is omitted, portal/proxy/connectivity/stability are marked `skipped`.

## Monorepo commands
```bash
pnpm test
pnpm build
pnpm typecheck
```

## Demo
```bash
pnpm --filter edgecheck-nextjs-example dev
```
Open http://localhost:3000 and click **Run EdgeCheck**.

## Default example assumptions
- canaryDomain: `canary.behavent.io`
- diagEndpoint: `https://diag.behavent.io/v1/ping`
- expected canaries: `a.canary.behavent.io`, `b.canary.behavent.io`

The demo still runs if canaries are unresolved or config is partial; skipped probes are shown explicitly.
