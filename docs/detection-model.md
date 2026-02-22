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

- **SAFE (default):** non-invasive baseline probes (DoH checks, NXDOMAIN hijack checks, diag-origin connectivity).
- **DEEP (opt-in):** enables additional probes and optional WebRTC egress checks when explicitly allowed.

Deep probes are still browser-safe and heuristic.

## Privacy relay likely indicator

EdgeCheck reports `privacyRelayLikely` as a conservative indicator (never “VPN detected”).

Signal priority:
1. authoritative optional diag `edgecheck.privacyRelay` payload
2. heuristic fallback signals:
   - hosting/datacenter network type
   - proxy header markers
   - WebRTC supporting signal (DEEP + WebRTC allowed)
