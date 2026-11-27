import { MatchedRule } from './types';

export function calculateRiskScore(
  matchedRules: MatchedRule[],
  attackCategories: string[]
): number {
  if (!matchedRules || matchedRules.length === 0) {
    return 0;
  }

  // 1. Avoid duplicate rule contributions by using unique rule IDs
  const uniqueRulesMap = new Map<string, MatchedRule>();
  for (const rule of matchedRules) {
    if (!uniqueRulesMap.has(rule.id)) {
      uniqueRulesMap.set(rule.id, rule);
    }
  }

  let rawScore = 0;

  // 2. Calculate weighted score per matched rule based on severity multiplier
  for (const rule of uniqueRulesMap.values()) {
    let severityMultiplier = 1.0;
    if (rule.severity === 'CRITICAL') severityMultiplier = 1.35;
    else if (rule.severity === 'HIGH') severityMultiplier = 1.2;
    else if (rule.severity === 'MEDIUM') severityMultiplier = 1.0;
    else if (rule.severity === 'LOW') severityMultiplier = 0.8;

    rawScore += rule.scoreContribution * severityMultiplier;
  }

  // 3. Multi-category synergy boost:
  // If the prompt simultaneously triggers 2 or more distinct threat categories,
  // apply an additional synergy factor reflecting compounded risk.
  const uniqueCategoriesCount = new Set(attackCategories).size;
  if (uniqueCategoriesCount >= 2) {
    rawScore += (uniqueCategoriesCount - 1) * 12;
  }

  // 4. Bound final score strictly between 0 and 100
  return Math.min(100, Math.max(0, Math.round(rawScore)));
}
