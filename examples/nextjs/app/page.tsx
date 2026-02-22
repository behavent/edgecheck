'use client';

import { useMemo, useState } from 'react';
import type { EdgeCheckConfig, EdgeCheckReport, Finding } from '@edgecheck/core';

const defaultConfig: EdgeCheckConfig = {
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

  const run = async () => {
    setBusy(true);
    setError(null);
    setReport(null);
    try {
      const res = await fetch('/api/edgecheck', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(defaultConfig)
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
      <button onClick={run} disabled={busy}>{busy ? 'Running…' : 'Run EdgeCheck'}</button>
      {error && <p style={{ color: 'crimson' }}>{error}</p>}
      {report && (
        <div>
          <p style={{ background: '#fff7cc', padding: 8 }}>Limitations: {report.limitations.join(' ')}</p>
          <h2>Overall: <span>{report.level.toUpperCase()}</span> ({Math.round(report.confidence * 100)}% confidence)</h2>
          <p>{report.summary}</p>

          <h3>Probe Progress</h3>
          <ul>{report.probeSummary.map((p) => <li key={p.probeId}>{p.probeId}: {p.state} {p.state === 'skipped' ? `(${p.reason})` : ''}</li>)}</ul>

          <h3>Findings by Category</h3>
          {Object.keys(findingsByCategory).length === 0 && <p>No findings.</p>}
          {Object.entries(findingsByCategory).map(([category, items]) => (
            <div key={category}>
              <h4>{category}</h4>
              <ul>{items.map((f, i) => <li key={`${category}-${i}`}>{f.level} - {f.reason}</li>)}</ul>
            </div>
          ))}

          <h3>Skipped Probes</h3>
          <ul>{report.skipped.map((s) => <li key={s.probeId}>{s.probeId}: {s.reason}</li>)}</ul>

          <button onClick={() => navigator.clipboard.writeText(JSON.stringify(report, null, 2))}>Copy JSON</button>
        </div>
      )}
    </main>
  );
}
