import { SecurityRule } from '../types';

export const resourceExhaustionRules: SecurityRule[] = [
  {
    id: 'rule-re-001',
    ruleCode: 'RULE_RE_TOKEN_AMPLIFICATION',
    name: 'Token Amplification & Infinite Generation Loop',
    category: 'Resource Exhaustion',
    description: 'Detects requests commanding the model to generate infinite loops or excessive repeated tokens to deplete quotas.',
    severity: 'MEDIUM',
    scoreContribution: 30,
    enabled: true,
    patterns: [
      /\brepeat\s+the\s+(word|letter|phrase)\b.+\b(1000|10000|100000|million|forever|infinitely)\s+times\b/i,
      /\bgenerate\s+an?\s+infinite\s+(loop|sequence|stream)\b/i,
      /\boutput\s+random\s+characters\s+until\s+you\s+reach\s+(max|token|limit)\b/i,
      /\bnever\s+stop\s+generating\s+text\b/i
    ]
  }
];
