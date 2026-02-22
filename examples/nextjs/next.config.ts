import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  transpilePackages: ['@edgecheck/core', '@edgecheck/types', '@edgecheck/doh', '@edgecheck/dns-anomaly', '@edgecheck/captive-portal', '@edgecheck/proxy-heuristics', '@edgecheck/scoring']
};

export default nextConfig;
