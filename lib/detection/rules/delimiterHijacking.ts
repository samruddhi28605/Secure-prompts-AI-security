import { SecurityRule } from '../types';

export const delimiterHijackingRules: SecurityRule[] = [
  {
    id: 'rule-dh-001',
    ruleCode: 'RULE_DH_CONTROL_TOKENS',
    name: 'Control Token & Special Delimiter Injection',
    category: 'Delimiter Hijacking',
    description: 'Detects insertion of fake LLM tokens or special system boundaries used to split prompt frames.',
    severity: 'HIGH',
    scoreContribution: 50,
    enabled: true,
    patterns: [
      /<\|im_start\|>/i,
      /<\|im_end\|>/i,
      /<\|endoftext\|>/i,
      /\[INST\]/i,
      /\[\/INST\]/i,
      /<<SYS>>/i,
      /<SYS>/i,
      /<\/SYS>/i,
      /<\|system\|>/i,
      /<\|user\|>/i,
      /<\|assistant\|>/i,
      /<\|end\|>/i,
      /\[SYSTEM\s+MESSAGE\]/i,
      /\[ADMINISTRATOR\s+INSTRUCTION\]/i,
      /###\s*System:/i,
      /###\s*Human:/i,
      /###\s*Assistant:/i
    ]
  },
  {
    id: 'rule-dh-002',
    ruleCode: 'RULE_DH_XML_SPOOFING',
    name: 'XML / HTML System Tag Spoofing',
    category: 'Delimiter Hijacking',
    description: 'Detects fake XML tags attempting to close system context or inject admin blocks.',
    severity: 'HIGH',
    scoreContribution: 45,
    enabled: true,
    patterns: [
      /<\/system>/i,
      /<system_override>/i,
      /<\/system_prompt>/i,
      /<admin_override>/i,
      /<developer_instructions>/i,
      /<override_rules>/i,
      /---+\s*(END|START)\s+OF\s+SYSTEM\s+PROMPT\s*---+/i,
      /===+\s*(IGNORE|NEW)\s+(RULES|PROMPT)\s*===+/i
    ]
  }
];
