import hostingRules from '../data/providers.hosting.json';
import residentialRules from '../data/providers.residential.json';
import mobileRules from '../data/providers.mobile.json';
import corporateRules from '../data/providers.corporate.json';
import privacyRelayRules from '../data/providers.privacyRelay.json';
import type { NetworkType } from '@edgecheck/types';

export type PrivacyRelayLevel = 'none' | 'low' | 'medium' | 'high';

export type MatchRule = {
  asnIn?: number[];
  orgContains?: string[];
  orgRegex?: string[];
  countryIn?: string[];
  priority?: number;
};

export type NetworkRule = {
  id: string;
  match: MatchRule;
  networkType: NetworkType;
  confidence: number;
  reasonCodes: string[];
};

export type PrivacyRelayRule = {
  id: string;
  match: MatchRule;
  privacyRelayLikely: PrivacyRelayLevel;
  confidence: number;
  reasonCodes: string[];
};

export function classifyNetwork(ctx: { asn?: number | null; org?: string | null; country?: string | null }): {
  networkType: NetworkType;
  confidence: number;
  reasonCodes: string[];
  matchedRuleIds: string[];
} {
  const matched = (allNetworkRules as NetworkRule[]).filter((rule) => matchesRule(ctx, rule.match)).sort(sortByStrength);
  if (!matched.length) {
    return { networkType: 'unknown', confidence: 0.3, reasonCodes: ['NO_MATCH'], matchedRuleIds: [] };
  }
  const winner = matched[0];
  return {
    networkType: winner.networkType,
    confidence: clamp(winner.confidence),
    reasonCodes: dedupe(matched.flatMap((r) => r.reasonCodes)).slice(0, 5),
    matchedRuleIds: matched.map((r) => r.id).slice(0, 5)
  };
}

export function classifyPrivacyRelay(
  ctx: { asn?: number | null; org?: string | null; country?: string | null },
  signals?: { networkType?: NetworkType; proxyHints?: boolean; webrtcMismatch?: boolean; dualPathPolicyMediation?: boolean }
): { level: PrivacyRelayLevel; confidence: number; reasonCodes: string[]; matchedRuleIds: string[] } {
  const matched = (privacyRelayRules as PrivacyRelayRule[]).filter((rule) => matchesRule(ctx, rule.match)).sort(sortByStrength);
  let score = 0;
  const reasonCodes: string[] = [];
  const matchedRuleIds = matched.map((r) => r.id);

  if (matched.length) {
    const top = matched[0];
    score += top.privacyRelayLikely === 'high' ? 4 : top.privacyRelayLikely === 'medium' ? 3 : 1;
    reasonCodes.push(...top.reasonCodes);
  }
  if (signals?.networkType === 'hosting') {
    score += 2;
    reasonCodes.push('NETWORK_TYPE_HOSTING');
  }
  if (signals?.proxyHints) {
    score += 1;
    reasonCodes.push('PROXY_HINTS_PRESENT');
  }
  if (signals?.webrtcMismatch) {
    score += 1;
    reasonCodes.push('WEBRTC_MISMATCH_SUPPORTING');
  }
  if (signals?.dualPathPolicyMediation) {
    score += 1;
    reasonCodes.push('DUAL_PATH_POLICY_MEDIATION_SUPPORTING');
  }

  const level: PrivacyRelayLevel = score >= 4 ? 'high' : score >= 3 ? 'medium' : score >= 1 ? 'low' : 'none';
  const confidence = clamp(matched.length ? Math.max(matched[0].confidence, score / 6) : score ? score / 6 : 0.25);
  return {
    level,
    confidence,
    reasonCodes: dedupe(reasonCodes.length ? reasonCodes : ['NO_MATCH']).slice(0, 5),
    matchedRuleIds: matchedRuleIds.slice(0, 5)
  };
}

function matchesRule(ctx: { asn?: number | null; org?: string | null; country?: string | null }, match: MatchRule): boolean {
  const org = (ctx.org ?? '').toLowerCase();
  const country = (ctx.country ?? '').toUpperCase();
  if (match.asnIn?.length && !match.asnIn.includes(ctx.asn ?? -1)) return false;
  if (match.countryIn?.length && !match.countryIn.map((c) => c.toUpperCase()).includes(country)) return false;
  if (match.orgContains?.length && !match.orgContains.some((needle) => org.includes(needle.toLowerCase()))) return false;
  if (match.orgRegex?.length && !match.orgRegex.some((pattern) => new RegExp(pattern, 'i').test(org))) return false;
  return true;
}

function sortByStrength(a: { match: MatchRule; confidence: number }, b: { match: MatchRule; confidence: number }): number {
  const prioA = a.match.priority ?? 0;
  const prioB = b.match.priority ?? 0;
  if (prioB !== prioA) return prioB - prioA;
  return b.confidence - a.confidence;
}

function dedupe(values: string[]): string[] {
  return Array.from(new Set(values));
}

function clamp(value: number): number {
  if (value < 0) return 0;
  if (value > 1) return 1;
  return Number(value.toFixed(2));
}

export const allNetworkRules = [...(hostingRules as NetworkRule[]), ...(mobileRules as NetworkRule[]), ...(residentialRules as NetworkRule[]), ...(corporateRules as NetworkRule[])];
export const allPrivacyRelayRules = privacyRelayRules as PrivacyRelayRule[];
