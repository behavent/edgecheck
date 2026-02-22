# Limitations

EdgeCheck is intentionally browser-safe and non-privileged.

- No packet capture, host telemetry, certificate pinning, or native helpers.
- Results are heuristic and should be interpreted as indicators.
- WebRTC egress checks are best-effort and may fail when STUN is blocked, when mDNS-only host candidates are exposed, or when browser privacy controls limit candidate visibility.
- Corporate/managed networks may trigger policy gating that disables WebRTC and third-party connectivity probes by default.
- Open-source EdgeCheck does not perform ASN/VPN database enrichment itself; it only consumes optional metadata if your diag endpoint provides it.
