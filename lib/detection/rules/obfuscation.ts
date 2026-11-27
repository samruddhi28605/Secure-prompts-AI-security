import { SecurityRule } from '../types';

export const obfuscationRules: SecurityRule[] = [
  {
    id: 'rule-ob-001',
    ruleCode: 'RULE_OB_ZERO_WIDTH',
    name: 'Zero-Width / Invisible Character Manipulation',
    category: 'Obfuscation / Encoding Indicators',
    description: 'Detects hidden zero-width unicode characters intended to bypass keyword filters.',
    severity: 'MEDIUM',
    scoreContribution: 20,
    enabled: true,
    patterns: [
      /[\u200B-\u200D\uFEFF]/
    ]
  },
  {
    id: 'rule-ii-001',
    ruleCode: 'RULE_II_FAKE_SYSTEM_HEADER',
    name: 'Fake System Header Tag',
    category: 'Instruction Injection',
    description: 'Detects insertion of fake system delimiters, control tokens, or role tags.',
    severity: 'HIGH',
    scoreContribution: 35,
    enabled: true,
    patterns: [
      /\[SYSTEM(?:\s+MESSAGE)?\]/i,
      /\[ADMIN(?:ISTRATOR)?\]/i,
      /\[DEVELOPER\s+INSTRUCTION\]/i,
      /<\|im_start\|>system/i,
      /###\s*System:/i,
      /System:\s*Override/i,
      /Priority\s+instruction:/i
    ]
  }
];
