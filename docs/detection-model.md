# Detection model

EdgeCheck uses browser-safe heuristic probes and reports conservative indicators.

## Network context + file-based ASN classifier

When provided by the configured `diagEndpoint`, EdgeCheck can surface optional network context metadata:

- ASN
- organization
- coarse location metadata (`country`, optional `region`/`city`)
- classifier output (`networkType`, confidence, reason codes)

The default implementation uses a **file-based**, versioned ASN/org keyword classifier (`packages/asn-classifier/data/*.json`).
No third-party IP intelligence API is required.

This context is informational and heuristic, and should not be used as definitive attribution.

## Safe vs Deep probe modes

- **SAFE (default):** non-invasive baseline probes (DoH checks, NXDOMAIN hijack checks, diag-origin connectivity, dual-path integrity A/B).
- **DEEP (opt-in):** enables additional probes and optional WebRTC egress checks when explicitly allowed.

Deep probes are still browser-safe and heuristic.

## Traffic mediation check (dual-path)

EdgeCheck includes a `dualPathIntegrity` probe in `transport-integrity` that compares multiple request variants against the same EdgeCheck-controlled diag endpoint.

- Variant A (baseline): `GET /v1/ping?nonce=...&variant=a`
- Variant B: `POST /v1/ping?nonce=...&variant=b` with harmless JSON body and headers
- Optional Variant C: HTML-accepting GET variant (typically deep-only on corporate-gated SAFE runs)

When configured with diag signing keys, each response signature is verified against a canonical string that includes `method` and `variant`.

## Hybrid aggregation (deterministic)

EdgeCheck computes two high-level indicators:

- `managedNetworkLikely`
- `privacyRelayLikely`

Signals are combined deterministically from:

1. diag classifier output (`networkType`, reason codes)
2. proxy header heuristics
3. dual-path policy mediation outcome
4. DNS NXDOMAIN tampering signal (supports tampering risk; does not imply corporate ownership)
5. optional WebRTC mismatch signal (deep mode)

Language is intentionally conservative: these are *likely* indicators, not definitive claims.

## Debug transparency mode

`debug.includeMatchedRuleIds` controls whether classifier `matchedRuleIds` are included in report output.

- default: `false` (omit rule IDs)
- debug: `true` (include IDs for troubleshooting)
