# Limitations

EdgeCheck is intentionally browser-safe and non-privileged.

- No packet capture, host telemetry, certificate pinning, or native helpers.
- Results are heuristic and should be interpreted as indicators.
- The ASN/org classifier is file-based pattern matching and can be wrong, stale, or incomplete.
- Dual-path integrity findings indicate possible policy-based interception/traffic mediation; they do not prove TLS MITM.
- WebRTC egress checks are best-effort and may fail when STUN is blocked, when mDNS-only host candidates are exposed, or when browser privacy controls limit candidate visibility.
- Corporate/managed networks may trigger policy gating that disables WebRTC and third-party connectivity probes by default; dual-path Variant C may also be gated outside DEEP mode.
- Public Wi-Fi, CGNAT, satellite/mobile backhaul, and enterprise egress can blur classification boundaries (residential vs mobile vs corporate vs hosting).
