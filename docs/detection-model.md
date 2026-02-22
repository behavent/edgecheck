# Detection model

Signals:
- DoH normalization across resolvers and record types.
- NXDOMAIN hijack check via random subdomain under canary domain.
- Fixed canary comparison only when user supplies expected answers.
- Optional diag endpoint checks for redirects/content mismatch/header markers.
- Optional walled-garden connectivity classifications.
- Stability jitter as supporting signal only.

Confidence:
- Confidence is explicit per finding (0..1).
- High-confidence reserved for strong contradictions (e.g., NXDOMAIN resolves).
- Deterministic aggregation in `@edgecheck/scoring` computes overall level.
