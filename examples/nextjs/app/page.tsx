'use client';

import { useState } from 'react';
import type { EdgeCheckConfig, EdgeCheckReport } from '@edgecheck/core';

const defaultConfig: EdgeCheckConfig = {
  canaryDomain: 'canary.behavent.io',
  diagEndpoint: 'https://diag.behavent.io/v1/ping',
  expectedCanaries: [
    { name: 'a.canary.behavent.io', expectedA: ['203.0.113.10'] },
    { name: 'b.canary.behavent.io', expectedA: ['203.0.113.11'] }
  ]
};

export default function Home() {
  const [report, setReport] = useState<EdgeCheckReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/edgecheck', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(defaultConfig)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.error ?? `Request failed: ${res.status}`;
        const details = data.details ? ` — ${data.details}` : '';
        const code = data.code ? ` [${data.code}]` : '';
        throw new Error(`${msg}${code}${details}`);
      }
      setReport(data as EdgeCheckReport);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <main style={{ fontFamily: 'sans-serif', maxWidth: 900, margin: '0 auto', padding: 24 }}>
      <h1>EdgeCheck Demo</h1>
      <button onClick={run} disabled={busy}>{busy ? 'Running…' : 'Run EdgeCheck'}</button>
      {error && (
        <div style={{ color: 'crimson', marginTop: 8 }}>
          <strong>Error</strong>
          <p style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{error}</p>
        </div>
      )}
      {report && (
        <div>
          <h2>Overall: <span>{report.overallLevel.toUpperCase()}</span></h2>
          <h3>Findings</h3>
          <ul>{report.findings.map((f, i) => <li key={i}>{f.level} [{f.category}] - {f.reason}</li>)}</ul>
          <h3>Probe Timings</h3>
          <ul>{report.timings.map((t) => <li key={t.probe}>{t.probe}: {t.durationMs.toFixed(1)}ms</li>)}</ul>
          <h3>Probe States</h3>
          <ul>
            {Object.entries(report.probes).map(([name, probe]) => <li key={name}>{name}: {probe.state}</li>)}
          </ul>
          <button onClick={() => navigator.clipboard.writeText(JSON.stringify(report, null, 2))}>Copy JSON</button>
        </div>
      )}
    </main>
  );
}
