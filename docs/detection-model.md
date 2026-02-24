# Detection model

EdgeCheck uses browser-safe heuristic probes and reports conservative indicators.

## Network Context

When provided by the configured `diagEndpoint`, EdgeCheck can surface optional network context metadata:

- ASN
- organization
- coarse location metadata (`country`, optional `region`/`city`)
- inferred network type (`residential`, `mobile`, `hosting`, `corporate`, `unknown`)
- confidence and sources

Open-source EdgeCheck **does not require** these fields. The reference Cloudflare Worker can optionally provide ASN/org/location fields from `request.cf` edge metadata.

This context is informational and heuristic, and should not be used as definitive attribution.

## Safe vs Deep probe modes

- **SAFE (default):** non-invasive baseline probes (DoH checks, NXDOMAIN hijack checks, diag-origin connectivity, dual-path integrity A/B).
- **DEEP (opt-in):** enables additional probes and optional WebRTC egress checks when explicitly allowed.

Deep probes are still browser-safe and heuristic.

## Traffic Mediation Check (Dual-Path)

EdgeCheck includes a `dualPathIntegrity` probe in `transport-integrity` that compares multiple request variants against the same EdgeCheck-controlled diag endpoint.

- Variant A (baseline): `GET /v1/ping?nonce=...&variant=a`
- Variant B: `POST /v1/ping?nonce=...&variant=b` with harmless JSON body and headers
- Optional Variant C: HTML-accepting GET variant (typically deep-only on corporate-gated SAFE runs)

When configured with diag signing keys, each response signature is verified against a canonical string that includes `method` and `variant`.

Findings use conservative language:

- **High:** mixed signed JSON vs HTML/redirect behaviors across variants, or variant signature verification failure.
- **Medium:** baseline success with variant-specific blocks/timeouts, or expected diag header missing on some variants.
- **Low:** significant latency divergence only.

This can indicate **policy-based interception / traffic mediation likely**. It does **not** claim confirmed TLS MITM.

## Privacy relay likely indicator

EdgeCheck reports `privacyRelayLikely` as a conservative indicator (never “VPN detected”).

Signal priority:
1. authoritative optional diag `edgecheck.privacyRelay` payload
2. heuristic fallback signals:
   - hosting/datacenter network type
   - proxy header markers
   - WebRTC supporting signal (DEEP + WebRTC allowed)
