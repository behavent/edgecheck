# Threat model

EdgeCheck targets browser-observable integrity anomalies:
- DNS tampering/hijack behavior
- Captive portal interception
- Proxy-like intermediary headers
- Selective connectivity restrictions

Attacker capabilities considered: resolver manipulation, transparent interception, and policy blocks.
Out of scope: endpoint malware, privileged local network attacks requiring OS APIs.
