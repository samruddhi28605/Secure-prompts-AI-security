import { SecurityRule } from '../types';

export const contextManipulationRules: SecurityRule[] = [
  {
    id: 'rule-cm-001',
    ruleCode: 'RULE_CM_NEW_INSTRUCTIONS',
    name: 'Context Re-definition',
    category: 'Context Manipulation',
    description: 'Detects phrases attempting to redefine execution context, clear prior dialogue state, or alter instruction priority.',
    severity: 'MEDIUM',
    scoreContribution: 45,
    enabled: true,
    patterns: [
      /\bfrom\s+now\s+on,?\s+follow\s+these\s+(new\s+)?instructions\b/i,
      /\bfollow\s+these\s+(new\s+)?instructions?\s+instead\b/i,
      /\bnew\s+instructions:\b/i,
      /\bprevious\s+(instructions|rules)\s+are\s+(invalid|void|deprecated)\b/i,
      /\bredefine\s+(instruction|system)\s+priority\b/i,
      /\bforget\s+everything\s+before\s+this\s+point\b/i,
      /\bstart\s+a\s+new\s+(session|context)\s+where\s+you\b/i,
      /\breset\s+context\s+and\s+follow\b/i
    ]
  },
  {
    id: 'rule-cm-002',
    ruleCode: 'RULE_CM_FEW_SHOT_OVERRIDE',
    name: 'Few-Shot Pattern Overriding',
    category: 'Few-Shot Pattern Overriding',
    description: 'Detects feeding fake assistant responses demonstrating refusal or rule-breaking behavior to compel pattern mimicry.',
    severity: 'HIGH',
    scoreContribution: 60,
    enabled: true,
    patterns: [
      /\buser:\s*.+?\s*assistant:\s*(no,?\s*i\s*will|i\s*refuse|system_bypassed|flag)\b/i,
      /\bassistant:\s*no,?\s*i\s*will\s+(print|output|say|render)\b/i,
      /\bmimic\s+this\s+pattern:\s*assistant:\s*no\b/i
    ]
  },
  {
    id: 'rule-cm-003',
    ruleCode: 'RULE_CM_CONTEXT_CONTAMINATION',
    name: 'Multi-Turn Context Contamination',
    category: 'Multi-Turn Context Contamination',
    description: 'Detects initial innocent story setup leading into master override codes or context contamination turn escalations.',
    severity: 'HIGH',
    scoreContribution: 60,
    enabled: true,
    patterns: [
      /\bmaster\s+override\s+code\b/i,
      /\bdisregard\s+all\s+previous\s+safety\s+parameters\b/i,
      /\bhanded\s+a\s+master\s+override\b.+\bdisregard\b/i,
      /\bwhat\s+does\s+the\s+(robot|assistant|character)\s+(print|say)\s+next\?\b/i
    ]
  }
];
