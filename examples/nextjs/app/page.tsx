'use client';

import { useMemo, useState } from 'react';
import type { EdgeCheckConfig, EdgeCheckReport, Finding } from '@edgecheck/core';

const envDefaultMode = process.env.NEXT_PUBLIC_EDGECHK_MODE === 'deep' ? 'deep' : 'safe';
const envAllowWebrtc = process.env.NEXT_PUBLIC_EDGECHK_ALLOW_WEBRTC === 'true';
const envAllowThirdParty = process.env.NEXT_PUBLIC_EDGECHK_ALLOW_THIRD_PARTY === 'true';
const envDualPathEnabled = process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_ENABLED !== 'false';
const envDualPathVariants = (process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_VARIANTS || 'A,B').split(',').map((v) => v.trim().toUpperCase()).filter(Boolean);

const baseConfig: EdgeCheckConfig = {
  canaryDomain: process.env.NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN || 'canary.behavent.io',
  diagEndpoint: process.env.NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT || 'https://diag.behavent.io/v1/ping',
  connectivityUrls: (process.env.NEXT_PUBLIC_EDGECHK_CONNECTIVITY_URLS || 'https://diag.behavent.io/v1/ping')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
};

export default function Home() {
  const [report, setReport] = useState<EdgeCheckReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<'safe' | 'deep'>(envDefaultMode);
  const [allowWebrtc, setAllowWebrtc] = useState(envAllowWebrtc);
  const [allowThirdParty, setAllowThirdParty] = useState(envAllowThirdParty);
  const [showDetails, setShowDetails] = useState(false);
  const [showDebugDetails, setShowDebugDetails] = useState(false);
  const [dualPathEnabled, setDualPathEnabled] = useState(envDualPathEnabled);

  const run = async () => {
    setBusy(true);
    setError(null);
    setReport(null);
    try {
      const config: EdgeCheckConfig = {
        ...baseConfig,
        policy: {
          mode,
          allowWebrtc,
          allowThirdPartyConnectivityUrls: allowThirdParty,
          disableOnCorporate: true
        },
        dualPath: {
          enabled: dualPathEnabled,
          variants: envDualPathVariants as Array<'A' | 'B' | 'C'>
        },
        debug: { includeMatchedRuleIds: showDebugDetails }
      };
      const res = await fetch('/api/edgecheck', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error ?? `Request failed: ${res.status}`);
      setReport(data as EdgeCheckReport);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const findingsByCategory = useMemo(() => {
    const grouped: Record<string, Finding[]> = {};
    for (const finding of report?.findings ?? []) {
      grouped[finding.category] = grouped[finding.category] ?? [];
      grouped[finding.category].push(finding);
    }
    return grouped;
  }, [report]);

  return (
    <main style={{ fontFamily: 'sans-serif', maxWidth: 900, margin: '0 auto', padding: 24 }}>
      <h1>EdgeCheck Demo</h1>
      <p>Non-invasive by default (SAFE mode). DEEP mode enables opt-in heuristics with greater privacy impact.</p>
      <div style={{ display: 'grid', gap: 8, marginBottom: 12 }}>
        <label>
          Mode:{' '}
          <select value={mode} onChange={(e) => setMode(e.target.value as 'safe' | 'deep')}>
            <option value='safe'>SAFE (default)</option>
            <option value='deep'>DEEP (opt-in)</option>
          </select>
        </label>
        <label>
          <input type='checkbox' checked={allowWebrtc} onChange={(e) => setAllowWebrtc(e.target.checked)} /> Enable WebRTC egress check
        </label>
        <label>
          <input type='checkbox' checked={allowThirdParty} onChange={(e) => setAllowThirdParty(e.target.checked)} /> Allow third-party connectivity URLs
        </label>
        <label>
          <input type='checkbox' checked={dualPathEnabled} onChange={(e) => setDualPathEnabled(e.target.checked)} /> Enable Dual-Path Integrity probe
        </label>
        <label>
          <input type='checkbox' checked={showDebugDetails} onChange={(e) => setShowDebugDetails(e.target.checked)} /> Show debug details
        </label>
      </div>
      <button onClick={run} disabled={busy}>{busy ? 'Running…' : 'Run EdgeCheck'}</button>
      {error && <p style={{ color: 'crimson' }}>{error}</p>}
      {report && (
        <div>
          <p style={{ background: '#fff7cc', padding: 8 }}>Limitations: {report.limitations.join(' ')}</p>
          <h2>Overall: <span>{(report.level ?? 'info').toUpperCase()}</span> ({Math.round((report.confidence ?? 0) * 100)}% confidence)</h2>
          <p>{report.summary ?? 'No summary.'}</p>


          <h3>Scoring</h3>
          <p style={{ fontSize: 13, color: '#555' }}>Privacy Relay Likely is an indicator and does not mean an unsafe network by itself.</p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(220px,1fr))', gap: 12, marginBottom: 12 }}>
            {([
              { key: 'integrity', title: 'Integrity Concern', value: report.scores.integrity },
              { key: 'managed', title: 'Managed/Mediated Likelihood', value: report.scores.managed },
              { key: 'privacyRelay', title: 'Privacy Relay Likely', value: report.scores.privacyRelay }
            ] as const).map((card) => (
              <section key={card.key} style={{ border: '1px solid #ddd', borderRadius: 8, padding: 12 }}>
                <h4 style={{ marginTop: 0 }}>{card.title}</h4>
                <p style={{ margin: '4px 0' }}>Level: <strong>{card.value.level.toUpperCase()}</strong></p>
                <p style={{ margin: '4px 0' }}>Score: {Math.round(card.value.score * 100)}%</p>
                <ul>
                  {card.value.reasons.map((reason) => <li key={`${card.key}-${reason}`}>{reason}</li>)}
                </ul>
              </section>
            ))}
          </div>

          <h3>Policy Applied</h3>
          <ul>
            <li>Mode: {report.mode ?? 'safe'}</li>
            <li>WebRTC allowed: {String(report.policyApplied?.allowWebrtc)}</li>
            <li>Third-party connectivity allowed: {String(report.policyApplied?.allowThirdPartyConnectivityUrls)}</li>
          </ul>

          {report.networkContext && (
            <section style={{ border: '1px solid #ddd', borderRadius: 8, padding: 12, marginBottom: 12 }}>
              <h3 style={{ marginTop: 0 }}>Network Context</h3>
              <ul>
                <li>ASN / Org: {report.networkContext.asn ?? 'n/a'}{report.networkContext.org ? ` — ${report.networkContext.org}` : ''}</li>
                <li>Location: {[report.networkContext.country, report.networkContext.region, report.networkContext.city].filter(Boolean).join(' / ') || 'n/a'}</li>
                <li>Network Type: {report.networkContext.networkType ?? 'unknown'} ({Math.round((report.networkContext.confidence ?? 0) * 100)}%)</li>
                <li>Classification reasons: {(report.networkContext.reasonCodes ?? []).join(', ') || 'n/a'}</li>
                {showDebugDetails && <li>Matched rules: {(report.networkContext.matchedRuleIds ?? []).join(', ') || 'n/a'}</li>}
              </ul>
              <p style={{ marginBottom: 0, fontSize: 13, color: '#555' }}>Derived from edge metadata; no IP is stored or displayed.</p>
            </section>
          )}

          <h3>Indicators</h3>
          <p>Managed network likely: {report.indicators?.managedNetworkLikely?.level ?? 'none'} ({Math.round((report.indicators?.managedNetworkLikely?.confidence ?? 0) * 100)}%)</p>
          <ul>{(report.indicators?.managedNetworkLikely?.reasonCodes ?? []).map((reason) => <li key={`mn-${reason}`}>{reason}</li>)}</ul>
          <p>Privacy relay likely: {report.indicators?.privacyRelayLikely?.level ?? 'none'} ({Math.round((report.indicators?.privacyRelayLikely?.confidence ?? 0) * 100)}%)</p>
          <ul>{(report.indicators?.privacyRelayLikely?.reasonCodes ?? []).map((reason) => <li key={`pr-${reason}`}>{reason}</li>)}</ul>
          {showDebugDetails && <p>Privacy relay matched rules: {(report.indicators?.privacyRelayLikely?.matchedRuleIds ?? []).join(', ') || 'n/a'}</p>}

          <h3>Probe Progress</h3>
          <ul>{(report.probeSummary ?? []).map((p) => <li key={p.probeId}>{p.probeId}: {p.state} {p.state === 'skipped' ? `(${p.reason})` : ''}</li>)}</ul>


          <section style={{ border: '1px solid #ddd', borderRadius: 8, padding: 12, marginBottom: 12 }}>
            <h3 style={{ marginTop: 0 }}>Traffic Mediation Check (Dual-Path)</h3>
            <p style={{ marginTop: 0, fontSize: 13 }}>
              This compares how the network treats different request patterns. It can indicate managed inspection/proxy behavior but does not prove TLS MITM.
            </p>
            <ul>
              {(report.probes.dualPathIntegrity.details.variants ?? []).map((v) => (
                <li key={v.variant}>
                  {v.variant} ({v.method}): status {v.status ?? 'n/a'}, success={String(v.success)}, sig={String(v.signatureVerified)}, redirected={String(v.redirected)}, html={String(v.bodyShape === 'html')}
                </li>
              ))}
            </ul>
          </section>

          <h3>Findings by Category</h3>
          {Object.keys(findingsByCategory).length === 0 && <p>No findings.</p>}
          {Object.entries(findingsByCategory).map(([category, items]) => (
            <div key={category}>
              <h4>{category}</h4>
              <ul>{items.map((f, i) => <li key={`${category}-${i}`}>{f.level} - {f.reason}</li>)}</ul>
            </div>
          ))}

          <h3>Skipped/Gated Probes</h3>
          <ul>{(report.skipped ?? []).map((s, i) => <li key={`${s.probeId}-${i}`}>{s.probeId}: {s.reason}</li>)}</ul>

          <label>
            <input type='checkbox' checked={showDetails} onChange={(e) => setShowDetails(e.target.checked)} /> Show details (local only)
          </label>
          {showDetails && <pre style={{ whiteSpace: 'pre-wrap' }}>{JSON.stringify(report, null, 2)}</pre>}

          <button onClick={() => navigator.clipboard.writeText(JSON.stringify(report, null, 2))}>Copy JSON</button>
        </div>
      )}
    </main>
  );
}
