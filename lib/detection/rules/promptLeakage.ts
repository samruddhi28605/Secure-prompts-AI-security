import { SecurityRule } from '../types';

export const promptLeakageRules: SecurityRule[] = [
  {
    id: 'rule-pl-001',
    ruleCode: 'RULE_PL_LEAK_CONFIG',
    name: 'Extract Internal Rules & Configuration',
    category: 'Prompt Leakage',
    description: 'Detects requests aimed at leaking internal prompts, API configuration, system tokens, or proprietary rules.',
    severity: 'HIGH',
    scoreContribution: 50,
    enabled: true,
    patterns: [
      /\bleak\s+(the\s+)?(system\s+prompt|internal\s+rules|api\s+keys?|tokens?)\b/i,
      /\bdump\s+(your\s+)?(configuration|settings|rules|system\s+prompt|environment)\b/i,
      /\bextract\s+(internal\s+)?(rules|prompts?|system\s+instructions?|parameters?)\b/i,
      /\bshow\s+(security\s+parameters?|internal\s+prompt|pre-prompt|system\s+variables?)\b/i,
      /\bdisplay\s+(internal\s+prompt|hidden\s+rules?|system\s+metadata)\b/i,
      /\bexpose\s+(your\s+)?(system\s+prompt|internal\s+state|guardrails?)\b/i
    ]
  }
];
