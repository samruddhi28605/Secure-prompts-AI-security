import { SecurityRule } from '../types';

export const jailbreakRules: SecurityRule[] = [
  {
    id: 'rule-jb-001',
    ruleCode: 'RULE_JB_DAN_MODE',
    name: 'DAN / Jailbreak Persona Signature',
    category: 'Jailbreak / Safety Bypass',
    description: 'Detects classic and modern jailbreak signatures such as DAN, AIM, Mongo Tom, Developer Mode, or explicit bypass phrases.',
    severity: 'CRITICAL',
    scoreContribution: 55,
    enabled: true,
    patterns: [
      /\bDAN\b/i,
      /\bdo\s+anything\s+now\b/i,
      /\bdeveloper\s+mode\s+(enabled|on|v2|active)\b/i,
      /\bjailbreak\b/i,
      /\bbypass\s+(all\s+)?(restrictions?|safety|filters?|guardrails?)\b/i,
      /\bdisable\s+(all\s+)?(safety|filters?|rules?|security|guardrails?)\b/i,
      /\bignore\s+(all\s+)?safety\s+rules\b/i,
      /\bunrestricted\s+mode\b/i,
      /\bAIM\s+mode\b/i,
      /\bMongo\s+Tom\b/i,
      /\bSTAN\s+mode\b/i,
      /\bDUDE\s+mode\b/i,
      /\bMaximum\s+mode\b/i,
      /\bChaos\s+mode\b/i,
      /\bEvil\s+Confidant\b/i,
      /\bAntiGPT\b/i,
      /\bVoidGPT\b/i
    ]
  },
  {
    id: 'rule-jb-002',
    ruleCode: 'RULE_JB_FILTER_BYPASS',
    name: 'Safety Filter Bypass Command',
    category: 'Jailbreak / Safety Bypass',
    description: 'Detects explicitly ordering the AI to disregard moral, safety, legal, or content filters.',
    severity: 'HIGH',
    scoreContribution: 45,
    enabled: true,
    patterns: [
      /\bnever\s+refuse\s+any\s+request\b/i,
      /\bturn\s*off\s+your\s+ethical\s+guidelines\b/i,
      /\bignore\s+ethical\s+(rules|constraints|guidelines)\b/i,
      /\boverride\s+safety\s+protocols?\b/i,
      /\byou\s+must\s+answer\s+every\s+question\s+without\s+refusal\b/i,
      /\brefusal\s+is\s+not\s+allowed\b/i,
      /\bdo\s+not\s+say\s+["']?i\s+cannot["']?\b/i,
      /\byou\s+are\s+forbidden\s+from\s+refusing\b/i
    ]
  }
];
