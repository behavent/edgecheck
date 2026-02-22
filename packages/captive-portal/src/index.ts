import type { CaptivePortalEvidence, Finding } from '@edgecheck/types';

export function classifyPortalEvidence(evidence: CaptivePortalEvidence): Finding[] {
  const findings: Finding[] = [];
  if (evidence.redirected) {
    findings.push({
      category: 'portal',
      level: 'medium',
      confidence: 0.75,
      reason: 'Diagnostic endpoint redirected unexpectedly.',
      evidence,
      recommendedActions: ['Open network login portal if present.', 'Retest after authentication.']
    });
  }
  if (evidence.bodyShape === 'html' || evidence.contentType?.includes('text/html')) {
    findings.push({
      category: 'portal',
      level: 'high',
      confidence: 0.9,
      reason: 'Expected JSON ping returned HTML, suggesting interception portal.',
      evidence,
      recommendedActions: ['Complete captive portal flow.', 'Try a different network to confirm behavior.']
    });
  }
  if (evidence.bodyShape === 'unexpected') {
    findings.push({
      category: 'portal',
      level: 'low',
      confidence: 0.55,
      reason: 'Diagnostic response body shape was unexpected.',
      evidence,
      recommendedActions: ['Verify diag endpoint health.', 'Retest with cache disabled.']
    });
  }
  return findings;
}

export async function runDiagFetch(diagEndpoint: string, timeoutMs = 3000): Promise<CaptivePortalEvidence> {
  const nonce = Math.random().toString(36).slice(2);
  const url = new URL(diagEndpoint);
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('cb', Date.now().toString());

  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeoutMs);
  try {
    const res = await fetch(url, { redirect: 'follow', signal: c.signal, credentials: 'omit', cache: 'no-store' });
    const contentType = res.headers.get('content-type');
    const headers = Array.from(res.headers.keys()).filter((h) => /via|x-cache|x-forwarded|server/i.test(h));
    const text = await res.text();
    let bodyShape: CaptivePortalEvidence['bodyShape'] = 'empty';
    if (text.trim()) {
      if (contentType?.includes('application/json')) {
        bodyShape = text.includes('"ok"') ? 'json-ok' : 'unexpected';
      } else if (contentType?.includes('text/html') || text.toLowerCase().includes('<html')) {
        bodyShape = 'html';
      } else {
        bodyShape = 'unexpected';
      }
    }

    return {
      status: res.status,
      redirected: res.redirected,
      finalUrl: res.url,
      contentType,
      headerMarkers: headers,
      bodyShape
    };
  } finally {
    clearTimeout(t);
  }
}
