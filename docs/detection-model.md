# Detection model

EdgeCheck uses browser-safe heuristic probes and reports conservative indicators.

## 4-layer scoring model

EdgeCheck produces three additive score outputs under `report.scores`:

- `integrity`: **integrity concern** score for DNS/transport anomalies.
- `managed`: **managed/mediated likelihood** score for policy-controlled network behavior.
- `privacyRelay`: **privacy relay likely** indicator score (supporting signal, not an unsafe verdict).

Each score object contains:

- `score` in `[0..1]`
- `level` (`none|low|medium|high`) using thresholds:
  - `>= 0.80` high
  - `>= 0.55` medium
  - `>= 0.30` low
  - otherwise none
- `reasons`: deduped reason codes ordered by contribution

### Layer 1: DNS integrity

Max of applicable signals:

- NXDOMAIN hijack positive: `1.0`
- Canary CNAME mismatch: `0.8`
- DNS reference divergence:
  - NXDOMAIN vs non-NXDOMAIN: `0.9`
  - final CNAME differs: `0.7`
  - A/AAAA-only differs: `0.2`

### Layer 2: Transport integrity

Max of applicable signals:

- Signed diag invalid: `1.0`
- Signed diag missing when required: `0.8`
- Captive portal signature (HTML/redirect/content-type mismatch): `0.9`
- Dual-path divergence:
  - verified JSON vs portal/HTML/redirect: `0.8`
  - baseline OK but variant blocked/timeout: `0.6`
  - latency-only divergence: `0.2`

### Layer 3: Classification context

From diag `networkType` + confidence:

Managed context support:

- corporate: `0.7 * confidence`
- hosting: `0.3 * confidence`
- residential/mobile: `0.1 * confidence`
- unknown: `0.1`

Privacy relay context:

- if diag `privacyRelay` provided: map `none/low/medium/high` to `0/0.3/0.6/0.9 * confidence`
- else hosting: `0.4 * confidence` (supporting only)
- else unknown: `0.1`

### Layer 4: Egress support (deep mode only)

- WebRTC srflx mismatch supporting signal: `0.4`
- unavailable/blocked: `0.0`
- capped at `0.5`

## Weighted aggregation

`integrityScore`:

- `0.30*dnsIntegrity`
- `0.40*transportIntegrity`
- `0.20*managedContextSupport`
- `0.10*egressSupport`

`managedScore`:

- `0.45*classificationManaged`
- `0.35*dualPathMediation`
- `0.15*proxyHeaderHints`
- `0.05*egressSupport`

`privacyRelayScore`:

- primarily from diag privacy-relay signal if present
- otherwise from context + supporting hints

Overall report `level` remains for backward compatibility and is now selected as `max(integrity.level, managed.level)`.

## Network context + file-based ASN classifier

When provided by the configured `diagEndpoint`, EdgeCheck can surface optional network context metadata:

- ASN
- organization
- coarse location metadata (`country`, optional `region`/`city`)
- classifier output (`networkType`, confidence, reason codes)

The default implementation uses a **file-based**, versioned ASN/org keyword classifier (`packages/asn-classifier/data/*.json`).
No third-party IP intelligence API is required.

## Safe vs Deep probe modes

- **SAFE (default):** non-invasive baseline probes.
- **DEEP (opt-in):** enables additional probes and optional WebRTC egress checks when explicitly allowed.

## Important limitations

- Browser/API constraints mean results are heuristic and cannot prove attacker control.
- TLS MITM cannot be confirmed from browser-safe telemetry alone.
- No privileged packet capture, host firewall telemetry, or native DNS stack inspection is performed.
