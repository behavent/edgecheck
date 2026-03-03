import { describe, expect, it } from 'vitest';
import { runEdgeCheck } from '../src/index';
import { vi } from 'vitest';

describe('UserFriendlyReport', () => {
    it('generates a passing friendly report for clean networks', async () => {
        const fetchMock = vi.fn(async (input: any) => {
            const url = String(input);
            if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) {
                // If it's a random subdomain check (long random string), return NXDOMAIN (Status 3)
                // Random subdomains in edgecheck are typically 10+ chars
                const queryParam = new URL(url).searchParams.get('name') || '';
                if (queryParam.length > 10 && queryParam.includes('canary')) {
                    return { json: async () => ({ Status: 3, Answer: [] }) };
                }
                return { json: async () => ({ Status: 0, Answer: [{ name: 'x', type: 1, data: '1.1.1.1' }] }) };
            }
            return {
                status: 200,
                ok: true,
                redirected: false,
                url,
                headers: new Headers({ 'content-type': 'application/json' }),
                text: async () => JSON.stringify({ ok: true, edgecheck: { network: { networkType: 'residential' } } })
            };
        });
        vi.stubGlobal('fetch', fetchMock as any);

        const perfMock = {
            getEntriesByName: vi.fn().mockReturnValue([{ nextHopProtocol: 'h3' }]),
            now: vi.fn().mockReturnValue(0)
        };
        vi.stubGlobal('performance', perfMock as any);

        const report = await runEdgeCheck({
            canaryDomain: 'canary.example',
            diagEndpoint: 'https://diag.example/v1/ping',
            policy: { mode: 'safe' } // Safe mode disables WebRTC probe noise
        });

        console.log('DEBUG REPORT:', JSON.stringify(report, null, 2));
        expect(report.friendly).toBeDefined();
        expect(report.friendly?.summary).toContain('healthy and secure');
        expect(report.friendly?.groups.every(g => g.status === 'pass')).toBe(true);
        expect(report.friendly?.vpnOrProxySuspected).toBe(false);

        vi.unstubAllGlobals();
    });

    it('generates a warning report for detected anomalies', async () => {
        const fetchMock = vi.fn(async (input: any) => {
            const url = String(input);
            if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) {
                return { json: async () => ({ Status: 0, Answer: [{ name: 'x', type: 1, data: '1.1.1.1' }] }) };
            }
            // Simulate a proxy/corporate network
            return {
                status: 200,
                ok: true,
                redirected: false,
                url,
                headers: new Headers({ 'content-type': 'application/json', 'Via': 'proxy' }),
                text: async () => JSON.stringify({ ok: true, edgecheck: { network: { networkType: 'corporate' } } })
            };
        });
        vi.stubGlobal('fetch', fetchMock as any);

        const perfMock = {
            getEntriesByName: vi.fn().mockReturnValue([{ nextHopProtocol: 'http/1.1' }]),
            now: vi.fn().mockReturnValue(0)
        };
        vi.stubGlobal('performance', perfMock as any);

        const report = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping' });

        expect(report.friendly?.status).toBeUndefined(); // It doesn't have a status, group has
        const privacyGroup = report.friendly?.groups.find(g => g.name === 'Network Privacy');
        expect(privacyGroup?.status).toBe('warn');
        expect(privacyGroup?.description).toMatch(/VPN|proxy|privacy relay/);
        expect(report.friendly?.vpnOrProxySuspected).toBe(true);

        vi.unstubAllGlobals();
    });

    it('shows Network Privacy warn and VPN/proxy message when diag reports privacyRelay (e.g. Cloudflare ASN)', async () => {
        const fetchMock = vi.fn(async (input: any) => {
            const url = String(input);
            if (url.includes('dns.google') || url.includes('cloudflare-dns.com')) {
                return { json: async () => ({ Status: 0, Answer: [{ name: 'x', type: 1, data: '1.1.1.1' }] }) };
            }
            // No proxy headers; diag returns privacyRelay (e.g. Cloudflare WARP / corporate ASN)
            return {
                status: 200,
                ok: true,
                redirected: false,
                url,
                headers: new Headers({ 'content-type': 'application/json' }),
                text: async () => JSON.stringify({
                    ok: true,
                    edgecheck: {
                        network: { networkType: 'corporate' },
                        privacyRelay: { level: 'high', confidence: 0.9, reasonCodes: ['CLOUDFLARE_WARP'] }
                    }
                })
            };
        });
        vi.stubGlobal('fetch', fetchMock as any);

        const perfMock = {
            getEntriesByName: vi.fn().mockReturnValue([{ nextHopProtocol: 'h3' }]),
            now: vi.fn().mockReturnValue(0)
        };
        vi.stubGlobal('performance', perfMock as any);

        const report = await runEdgeCheck({ canaryDomain: 'canary.example', diagEndpoint: 'https://diag.example/v1/ping', policy: { mode: 'safe' } });

        expect(report.friendly?.vpnOrProxySuspected).toBe(true);
        const privacyGroup = report.friendly?.groups.find(g => g.name === 'Network Privacy');
        expect(privacyGroup?.status).toBe('warn');
        expect(privacyGroup?.description).toMatch(/VPN|proxy|privacy relay/);
        expect(privacyGroup?.description).toMatch(/ASN|Cloudflare/);

        vi.unstubAllGlobals();
    });
});
