import type { CaptivePortalEvidence, Finding, NetworkType } from '@edgecheck/types';

const PORTAL_KEYWORDS = ['login', 'sign in', 'captive', 'accept terms', 'wi-fi'];

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function asNetworkType(value: unknown): NetworkType | undefined {
  if (value === 'residential' || value === 'mobile' || value === 'hosting' || value === 'corporate' || value === 'unknown') return value;
  return undefined;
}

export function classifyPortalEvidence(evidence: CaptivePortalEvidence): Finding[] {
  const findings: Finding[] = [];
  const contentType = evidence.contentType?.toLowerCase() ?? '';

  if (evidence.redirectChainLength > 2) {
    findings.push({
      category: 'portal',
      level: 'medium',
      confidence: 0.72,
      reason: 'Diagnostic endpoint followed an unusual redirect chain.',
      evidence,
      recommendedActions: ['Check for captive portal interception.', 'Retry after authenticating to the network.']
    });
  }

  if (evidence.bodyShape === 'html' || contentType.includes('text/html') || contentType.includes('text/plain')) {
    findings.push({
      category: 'portal',
      level: 'high',
      confidence: 0.9,
      reason: 'Expected JSON ping returned HTML/text, suggesting interception or content mismatch.',
      evidence,
      recommendedActions: ['Complete captive portal flow if prompted.', 'Retest on a trusted network.']
    });
  }

  if ((evidence.portalKeywords?.length ?? 0) > 0) {
    findings.push({
      category: 'portal',
      level: 'medium',
      confidence: 0.78,
      reason: 'Response body contains portal-like keywords.',
      evidence,
      recommendedActions: ['Open network login page and complete authentication.', 'Retry connectivity checks.']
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
    const text = await res.text();
    const headerMarkers = Array.from(res.headers.keys()).filter((h) => /via|x-cache|x-forwarded|server|location/i.test(h));

    const normalizedBody = text.toLowerCase();
    const portalKeywords = PORTAL_KEYWORDS.filter((keyword) => normalizedBody.includes(keyword));
    let bodyShape: CaptivePortalEvidence['bodyShape'] = 'empty';
    if (text.trim()) {
      if (contentType?.includes('application/json')) bodyShape = text.includes('"ok"') ? 'json-ok' : 'unexpected';
      else if (contentType?.includes('text/html') || text.toLowerCase().includes('<html')) bodyShape = 'html';
      else bodyShape = 'unexpected';
    }

    const finalOrigin = res.url ? new URL(res.url).origin : undefined;
    const redirectChainLength = res.redirected ? 1 : 0;

    let parsed: any;
    if (contentType?.includes('application/json')) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
    }

    return {
      status: res.status,
      redirectChainLength,
      finalOrigin,
      contentType,
      headerMarkers,
      bodyShape,
      portalKeywords,
      diagOk: parsed?.ok,
      nonce: typeof parsed?.nonce === 'string' ? parsed.nonce : undefined,
      ts: typeof parsed?.ts === 'string' ? parsed.ts : undefined,
      diagNetworkContext: parsed?.edgecheck?.network
        ? {
            asn: asNumber(parsed.edgecheck.network.asn),
            org: asString(parsed.edgecheck.network.org),
            country: asString(parsed.edgecheck.network.country),
            region: asString(parsed.edgecheck.network.region),
            city: asString(parsed.edgecheck.network.city),
            networkType: asNetworkType(parsed.edgecheck.network.networkType),
            confidence: asNumber(parsed.edgecheck.network.confidence),
            sources: ['diagEndpoint']
          }
        : undefined,
      diagPrivacyRelay: parsed?.edgecheck?.privacyRelay
        ? {
            level: parsed.edgecheck.privacyRelay.level,
            confidence: parsed.edgecheck.privacyRelay.confidence,
            reasonCodes: Array.isArray(parsed.edgecheck.privacyRelay.reasonCodes) ? parsed.edgecheck.privacyRelay.reasonCodes : []
          }
        : undefined
    };
  } finally {
    clearTimeout(t);
  }
}
