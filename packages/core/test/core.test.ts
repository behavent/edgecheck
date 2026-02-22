import { describe, expect, it, vi } from 'vitest';
import { runEdgeCheck } from '../src/index';

describe('runEdgeCheck', () => {
  it('includes skipped probes when diagEndpoint missing', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ json: async () => ({ Status: 3, Answer: [] }) });
    vi.stubGlobal('fetch', fetchMock as any);

    const report = await runEdgeCheck({ canaryDomain: 'canary.example' });
    expect(report.skipped.some((s) => s.probeId === 'captivePortal')).toBe(true);
    expect(report.probeSummary.some((p) => p.state === 'skipped')).toBe(true);

    vi.unstubAllGlobals();
  });

  it('supports optional integration test against real diag', async () => {
    if (process.env.EDGECHK_INTEGRATION !== '1') return;
    const report = await runEdgeCheck({
      canaryDomain: 'canary.behavent.io',
      diagEndpoint: 'https://diag.behavent.io/v1/ping',
      runs: { diagPing: 1 }
    });
    expect(report.probes.captivePortal.details.headerMarkers).toBeDefined();
  });
});
