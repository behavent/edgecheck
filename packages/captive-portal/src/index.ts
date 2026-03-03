import type { CaptivePortalEvidence, DualPathVariantOutcome, Finding, NetworkType } from '@edgecheck/types';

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

export function buildDiagCanonicalString(params: {
  nonce: string;
  ts: string;
  path: string;
  host: string;
  method: 'GET' | 'POST';
  variant: string;
}): string {
  return `edgecheck:v1|nonce=${params.nonce}|ts=${params.ts}|path=${params.path}|host=${params.host}|method=${params.method}|variant=${params.variant}`;
}

function b64ToBytes(value: string): Uint8Array {
  if (typeof atob === 'function') {
    const bin = atob(value);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  const buf = Buffer.from(value, 'base64');
  return Uint8Array.from(buf);
}

export async function verifyDiagSignature(params: {
  verificationKey: string;
  canonical: string;
  signature: string;
}): Promise<boolean> {
  if (!params.verificationKey || !params.signature || typeof crypto?.subtle?.importKey !== 'function') return false;
  try {
    const keyBytes = b64ToBytes(params.verificationKey);
    const sigBytes = b64ToBytes(params.signature);
    const keyBuf = keyBytes.slice().buffer as ArrayBuffer;
    const sigBuf = sigBytes.slice().buffer as ArrayBuffer;
    const msgBuf = new TextEncoder().encode(params.canonical).buffer as ArrayBuffer;
    let key: CryptoKey;
    try {
      key = await crypto.subtle.importKey('raw', keyBuf, { name: 'Ed25519' }, false, ['verify']);
    } catch {
      key = await crypto.subtle.importKey('spki', keyBuf, { name: 'Ed25519' }, false, ['verify']);
    }
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBuf, msgBuf);
  } catch {
    return false;
  }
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
          networkType: asNetworkType(parsed.edgecheck.classification?.networkType ?? parsed.edgecheck.network.networkType),
          confidence: asNumber(parsed.edgecheck.classification?.confidence ?? parsed.edgecheck.network.confidence),
          reasonCodes: Array.isArray(parsed.edgecheck.classification?.reasonCodes) ? parsed.edgecheck.classification.reasonCodes : [],
          matchedRuleIds: Array.isArray(parsed.edgecheck.classification?.matchedRuleIds) ? parsed.edgecheck.classification.matchedRuleIds : undefined,
          sources: ['diagEndpoint']
        }
        : undefined,
      diagPrivacyRelay: parsed?.edgecheck?.privacyRelay
        ? {
          level: parsed.edgecheck.privacyRelay.level,
          confidence: parsed.edgecheck.privacyRelay.confidence,
          reasonCodes: Array.isArray(parsed.edgecheck.privacyRelay.reasonCodes) ? parsed.edgecheck.privacyRelay.reasonCodes : [],
          matchedRuleIds: Array.isArray(parsed.edgecheck.privacyRelay.matchedRuleIds) ? parsed.edgecheck.privacyRelay.matchedRuleIds : undefined
        }
        : undefined,
      detectedSecurityServices: Array.isArray(parsed?.edgecheck?.detectedHeaders) && parsed.edgecheck.detectedHeaders.length > 0
        ? parsed.edgecheck.detectedHeaders
        : undefined
    };
  } finally {
    clearTimeout(t);
  }
}

export async function runDiagRequestVariant(params: {
  diagEndpoint: string;
  variant: 'A' | 'B' | 'C';
  timeoutMs: number;
  signingEnabled: boolean;
  verificationKey?: string;
}): Promise<DualPathVariantOutcome> {
  const nonce = crypto.randomUUID();
  const variantLower = params.variant.toLowerCase();
  const url = new URL(params.diagEndpoint);
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('variant', variantLower);

  const init: RequestInit = {
    method: params.variant === 'B' ? 'POST' : 'GET',
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'follow',
    headers: {}
  };

  if (params.variant === 'B') {
    init.headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
      'X-EdgeCheck-Probe': 'dualpath-b'
    };
    init.body = JSON.stringify({ nonce, t: 'b' });
  } else if (params.variant === 'C') {
    init.headers = {
      Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
    };
  }

  const aborter = new AbortController();
  const timer = setTimeout(() => aborter.abort(), params.timeoutMs);
  const started = performance.now();

  try {
    const response = await fetch(url, { ...init, signal: aborter.signal });
    const text = await response.text();
    const contentType = response.headers.get('content-type');
    const parsed = contentType?.includes('application/json') ? JSON.parse(text) : undefined;
    const method = init.method as 'GET' | 'POST';

    let bodyShape: DualPathVariantOutcome['bodyShape'] = 'empty';
    if (text.trim()) {
      if (contentType?.includes('application/json')) bodyShape = text.includes('"ok"') ? 'json-ok' : 'unexpected';
      else if (contentType?.includes('text/html') || text.toLowerCase().includes('<html')) bodyShape = 'html';
      else bodyShape = 'unexpected';
    }

    let signatureVerified: boolean | undefined;
    if (params.signingEnabled) {
      const sig = parsed?.edgecheck?.diag?.signature;
      const signedNonce = parsed?.nonce;
      const ts = parsed?.ts;
      if (typeof sig === 'string' && typeof signedNonce === 'string' && typeof ts === 'string' && params.verificationKey) {
        // Bind verification to the nonce we generated for this request.
        // If the response nonce does not match, treat the signature as invalid
        // to avoid accepting replayed payloads for a different request.
        if (signedNonce !== nonce) {
          signatureVerified = false;
        } else {
          const canonical = buildDiagCanonicalString({
            nonce,
            ts,
            path: url.pathname,
            host: url.host,
            method,
            variant: variantLower
          });
          signatureVerified = await verifyDiagSignature({ verificationKey: params.verificationKey, canonical, signature: sig });
        }
      } else {
        signatureVerified = false;
      }
    }

    return {
      variant: params.variant,
      method,
      success: response.ok,
      status: response.status,
      redirected: response.redirected,
      finalOrigin: response.url ? new URL(response.url).origin : undefined,
      contentType,
      hasDiagHeader: response.headers.get('X-EdgeCheck-Diag') === 'v1',
      signatureVerified,
      latencyMs: performance.now() - started,
      bodyShape
    };
  } catch (error) {
    return {
      variant: params.variant,
      method: init.method as 'GET' | 'POST',
      success: false,
      redirected: false,
      hasDiagHeader: false,
      latencyMs: performance.now() - started,
      error: (error as Error).message
    };
  } finally {
    clearTimeout(timer);
  }
}
