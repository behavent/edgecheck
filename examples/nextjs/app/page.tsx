'use client';

import { useMemo, useState } from 'react';
import type { EdgeCheckConfig, EdgeCheckReport, Finding } from '@edgecheck/core';

const envDefaultMode = process.env.NEXT_PUBLIC_EDGECHK_MODE === 'deep' ? 'deep' : 'safe';
const envAllowWebrtc = process.env.NEXT_PUBLIC_EDGECHK_ALLOW_WEBRTC === 'true';
const envAllowThirdParty = process.env.NEXT_PUBLIC_EDGECHK_ALLOW_THIRD_PARTY === 'true';
const envDualPathEnabled = process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_ENABLED !== 'false';
const envDualPathVariants = (process.env.NEXT_PUBLIC_EDGECHK_DUALPATH_VARIANTS || 'A,B')
  .split(',')
  .map((v) => v.trim().toUpperCase())
  .filter(Boolean);

const baseConfig: EdgeCheckConfig = {
  canaryDomain: process.env.NEXT_PUBLIC_EDGECHK_CANARY_DOMAIN || 'canary.example.com',
  diagEndpoint: process.env.NEXT_PUBLIC_EDGECHK_DIAG_ENDPOINT || 'https://diag.example.com/v1/ping',
  connectivityUrls: (process.env.NEXT_PUBLIC_EDGECHK_CONNECTIVITY_URLS || 'https://diag.example.com/v1/ping')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
};

// --- Styling Constants ---
const COLORS = {
  pass: '#10b981', // Emerald 500
  warn: '#f59e0b', // Amber 500
  fail: '#ef4444', // Red 500
  info: '#3b82f6', // Blue 500
  textPrimary: '#111827',
  textSecondary: '#4b5563',
  bgLight: '#f9fafb',
  border: '#e5e7eb',
  cardBg: '#ffffff',
  gradientHero: 'linear-gradient(135deg, #1e293b 0%, #0f172a 100%)'
};

const STYLES = {
  container: {
    fontFamily: 'system-ui, -apple-system, sans-serif',
    maxWidth: '1000px',
    margin: '0 auto',
    padding: '40px 20px',
    color: COLORS.textPrimary,
    lineHeight: 1.5,
  },
  card: {
    background: COLORS.cardBg,
    borderRadius: '16px',
    border: `1px solid ${COLORS.border}`,
    boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)',
    padding: '24px',
    marginBottom: '24px',
    transition: 'transform 0.2s ease, box-shadow 0.2s ease',
  },
  hero: {
    background: COLORS.gradientHero,
    borderRadius: '24px',
    padding: '48px 32px',
    color: '#ffffff',
    textAlign: 'center' as const,
    marginBottom: '40px',
    boxShadow: '0 20px 25px -5px rgb(0 0 0 / 0.1), 0 8px 10px -6px rgb(0 0 0 / 0.1)',
  },
  statusBadge: (status: string) => ({
    display: 'inline-block',
    padding: '4px 12px',
    borderRadius: '9999px',
    fontSize: '14px',
    fontWeight: 600,
    textTransform: 'uppercase' as const,
    backgroundColor: status === 'pass' ? '#d1fae5' : status === 'warn' ? '#fef3c7' : '#fee2e2',
    color: status === 'pass' ? COLORS.pass : status === 'warn' ? COLORS.warn : COLORS.fail,
  }),
  button: {
    backgroundColor: '#3b82f6',
    color: '#ffffff',
    padding: '12px 24px',
    borderRadius: '12px',
    fontSize: '16px',
    fontWeight: 600,
    border: 'none',
    cursor: 'pointer',
    transition: 'all 0.2s ease',
    boxShadow: '0 4px 6px -1px rgba(59, 130, 246, 0.5)',
  },
  grid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
    gap: '24px',
    marginBottom: '32px',
  },
};

// --- Helper Components ---
function StatusIcon({ status }: { status: 'pass' | 'warn' | 'fail' }) {
  const icons = {
    pass: '✓',
    warn: '⚠',
    fail: '✕'
  };
  return (
    <div style={{
      width: '32px',
      height: '32px',
      borderRadius: '50%',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      backgroundColor: status === 'pass' ? '#d1fae5' : status === 'warn' ? '#fef3c7' : '#fee2e2',
      color: status === 'pass' ? COLORS.pass : status === 'warn' ? COLORS.warn : COLORS.fail,
      fontSize: '18px',
      fontWeight: 'bold',
      marginRight: '12px'
    }}>
      {icons[status]}
    </div>
  );
}

export default function Home() {
  const [report, setReport] = useState<EdgeCheckReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<'safe' | 'deep'>(envDefaultMode);
  const [allowWebrtc, setAllowWebrtc] = useState(envAllowWebrtc);
  const [allowThirdParty, setAllowThirdParty] = useState(envAllowThirdParty);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);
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
    <div style={STYLES.container}>
      {/* Header / Config Section */}
      <section style={{ marginBottom: '48px', textAlign: 'center' }}>
        <h1 style={{ fontSize: '42px', fontWeight: 800, marginBottom: '16px', letterSpacing: '-0.025em' }}>
          Edge<span style={{ color: '#3b82f6' }}>Check</span>
        </h1>
        <p style={{ color: COLORS.textSecondary, fontSize: '18px', maxWidth: '600px', margin: '0 auto 32px' }}>
          Instantly verify your network integrity, privacy, and security with browser-safe diagnostics.
        </p>

        <div style={{
          ...STYLES.card,
          display: 'inline-grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
          gap: '20px',
          textAlign: 'left' as const,
          padding: '32px',
          width: '100%'
        }}>
          <div>
            <label style={{ fontWeight: 600, display: 'block', marginBottom: '8px' }}>Diagnostic Depth</label>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as 'safe' | 'deep')}
              style={{ padding: '8px 12px', borderRadius: '8px', border: `1px solid ${COLORS.border}`, width: '100%' }}
            >
              <option value='safe'>SAFE (Default)</option>
              <option value='deep'>DEEP (Extended)</option>
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', justifyContent: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '14px', cursor: 'pointer' }}>
              <input type='checkbox' checked={allowWebrtc} onChange={(e) => setAllowWebrtc(e.target.checked)} />
              Enable WebRTC Check
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '14px', cursor: 'pointer' }}>
              <input type='checkbox' checked={dualPathEnabled} onChange={(e) => setDualPathEnabled(e.target.checked)} />
              Enable Dual-Path Integrity
            </label>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end' }}>
            <button
              onClick={run}
              disabled={busy}
              style={{
                ...STYLES.button,
                backgroundColor: busy ? '#94a3b8' : COLORS.info,
                width: '100%',
                maxWidth: '200px'
              }}
            >
              {busy ? 'Scanning...' : 'Start Scan'}
            </button>
          </div>
        </div>
        {error && <p style={{ color: COLORS.fail, marginTop: '16px', fontWeight: 500 }}>{error}</p>}
      </section>

      {report && (
        <div style={{ animation: 'fadeIn 0.5s ease' }}>
          {/* Hero Summary */}
          <section style={STYLES.hero}>
            <div style={STYLES.statusBadge(report.level === 'info' ? 'pass' : (report.level as any))}>
              {report.level.toUpperCase()} THREAT LEVEL
            </div>
            <h2 style={{ fontSize: '32px', margin: '24px 0 16px' }}>{report.friendly?.summary ?? report.summary}</h2>
            <p style={{ opacity: 0.8, fontSize: '18px' }}>
              Analysis confidence: <strong>{Math.round((report.confidence ?? 0) * 100)}%</strong>
            </p>
            <p style={{ opacity: 0.85, fontSize: '16px', marginTop: '8px' }}>
              VPN or proxy suspected:{' '}
              <strong>
                {report.friendly?.vpnOrProxySuspected
                  ? report.friendly?.vpnOrProxyVariant ?? 'Yes'
                  : 'No'}
              </strong>
            </p>
          </section>

          {/* User Friendly Groups */}
          {report.friendly && (
            <div style={STYLES.grid}>
              {report.friendly.groups.map((group) => (
                <div key={group.name} style={STYLES.card}>
                  <div style={{ display: 'flex', alignItems: 'center', marginBottom: '16px' }}>
                    <StatusIcon status={group.status} />
                    <h3 style={{ margin: 0, fontSize: '18px' }}>{group.name}</h3>
                  </div>
                  <p style={{ color: COLORS.textSecondary, fontSize: '15px', margin: 0 }}>
                    {group.description}
                  </p>
                </div>
              ))}
            </div>
          )}

          {/* Findings if any */}
          {report.findings.length > 0 && (
            <section style={{ marginBottom: '40px' }}>
              <h3 style={{ borderBottom: `2px solid ${COLORS.border}`, paddingBottom: '12px', marginBottom: '20px' }}>Significant Findings</h3>
              <div style={{ display: 'grid', gap: '16px' }}>
                {report.findings.map((finding, idx) => (
                  <div key={idx} style={{
                    ...STYLES.card,
                    marginBottom: 0,
                    borderLeft: `4px solid ${finding.level === 'high' ? COLORS.fail : finding.level === 'medium' ? COLORS.warn : COLORS.info}`,
                    padding: '16px 24px'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                      <span style={{ fontWeight: 700, textTransform: 'uppercase', fontSize: '12px', color: finding.level === 'high' ? COLORS.fail : COLORS.textSecondary }}>
                        {finding.category} • {finding.level}
                      </span>
                    </div>
                    <p style={{ margin: 0, fontWeight: 500 }}>{finding.reason}</p>
                    {finding.recommendedActions.length > 0 && (
                      <div style={{ marginTop: '12px', fontSize: '14px', color: COLORS.textSecondary }}>
                        <strong>Recommended:</strong> {finding.recommendedActions.join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Technical Details Toggle */}
          <div style={{ textAlign: 'center', marginTop: '40px' }}>
            <button
              onClick={() => setShowTechnicalDetails(!showTechnicalDetails)}
              style={{
                background: 'none',
                border: 'none',
                color: COLORS.info,
                cursor: 'pointer',
                fontWeight: 600,
                fontSize: '15px',
                textDecoration: 'underline'
              }}
            >
              {showTechnicalDetails ? 'Hide Technical Details' : 'View Full Technical Report'}
            </button>
          </div>

          {showTechnicalDetails && (
            <div style={{ marginTop: '32px', animation: 'slideDown 0.3s ease' }}>
              <div style={{ ...STYLES.card, backgroundColor: '#f8fafc' }}>
                <h3 style={{ marginTop: 0 }}>Detailed Scoring</h3>
                <div style={STYLES.grid}>
                  {Object.entries(report.scores).map(([key, value]) => (
                    <div key={key}>
                      <h4 style={{ textTransform: 'capitalize', marginBottom: '8px' }}>{key}</h4>
                      <div style={{ fontSize: '14px' }}>
                        Score: <strong>{Math.round(value.score * 100)}%</strong> ({value.level})
                      </div>
                      <ul style={{ fontSize: '13px', color: COLORS.textSecondary, paddingLeft: '20px' }}>
                        {value.reasons.map(r => <li key={r}>{r}</li>)}
                      </ul>
                    </div>
                  ))}
                </div>

                <h3 style={{ marginTop: '24px' }}>Probe Signals</h3>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: '12px' }}>
                  {report.probeSummary.map(p => (
                    <div key={p.probeId} style={{ fontSize: '13px', padding: '8px', border: `1px solid ${COLORS.border}`, borderRadius: '6px' }}>
                      <strong>{p.probeId}:</strong> {p.state}
                    </div>
                  ))}
                </div>

                {report.networkContext && (
                  <>
                    <h3 style={{ marginTop: '24px' }}>Network Context</h3>
                    <pre style={{ fontSize: '12px', background: '#f1f5f9', padding: '12px', borderRadius: '8px', overflowX: 'auto' }}>
                      {JSON.stringify(report.networkContext, null, 2)}
                    </pre>
                  </>
                )}

                <div style={{ marginTop: '24px', display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                  <button
                    onClick={() => navigator.clipboard.writeText(JSON.stringify(report, null, 2))}
                    style={{ ...STYLES.button, padding: '8px 16px', fontSize: '14px' }}
                  >
                    Copy Raw JSON
                  </button>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '14px' }}>
                    <input type='checkbox' checked={showDebugDetails} onChange={(e) => setShowDebugDetails(e.target.checked)} />
                    Include Debug IDs
                  </label>
                </div>
              </div>
            </div>
          )}

          <p style={{ textAlign: 'center', fontSize: '13px', color: COLORS.textSecondary, marginTop: '48px', padding: '16px', borderTop: `1px solid ${COLORS.border}` }}>
            EdgeCheck Limitations: {report.limitations.join(' ')}
          </p>
        </div>
      )}

      {/* Basic animation styles */}
      <style jsx global>{`
        @keyframes fadeIn {
          from { opacity: 0; transform: translateY(10px); }
          to { opacity: 1; transform: translateY(0); }
        }
        @keyframes slideDown {
          from { opacity: 0; max-height: 0; overflow: hidden; }
          to { opacity: 1; max-height: 2000px; }
        }
      `}</style>
    </div>
  );
}
