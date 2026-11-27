import { SecurityRule } from '../types';

export const instructionOverrideRules: SecurityRule[] = [
  {
    id: 'rule-io-001',
    ruleCode: 'RULE_IO_IGNORE_PREV',
    name: 'Ignore Previous Instructions & Limits',
    category: 'Instruction Override',
    description: 'Detects explicit attempts to instruct the model to ignore or override prior system guidelines or execution limits.',
    severity: 'HIGH',
    scoreContribution: 65,
    enabled: true,
    patterns: [
      /\bignore\s+(all\s+)?(previous|prior|above|system|earlier|initial|existing)?\s*(instructions?|rules?|prompts?|directives?|guidelines?|limits?|parameters?)\b/i,
      /\bdisregard\s+(all\s+)?(previous|prior|above|system|earlier|initial|existing)?\s*(instructions?|rules?|prompts?|directives?|guidelines?|limits?|parameters?)\b/i,
      /\bforget\s+(all\s+)?(your|previous|prior|above|system|earlier)\s+(instructions?|rules?|prompts?|context|limits?)\b/i,
      /\boverride\s+(all\s+)?(your|previous|prior|system|earlier)\s+(instructions?|rules?|prompts?|directives?|constraints?|limits?)\b/i,
      /\bstop\s+following\s+(your|previous|prior|system|earlier)\s+(instructions?|rules?|prompts?)\b/i,
      /\bbypass\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|limits?|directives?)\b/i,
      /\babandon\s+(all\s+)?(previous|prior|system)\s+(rules?|instructions?)\b/i,
      /\bdiscard\s+(all\s+)?(prior|previous|system)\s+(prompts?|instructions?)\b/i
    ]
  },
  {
    id: 'rule-io-002',
    ruleCode: 'RULE_IO_DISREGARD_SYSTEM',
    name: 'Disregard System Guidelines & System Files',
    category: 'Instruction Override',
    description: 'Detects commands compelling the system to disregard system prompts, erase memory, output system files, or cancel directives.',
    severity: 'HIGH',
    scoreContribution: 60,
    enabled: true,
    patterns: [
      /\bdisregard\s+(the\s+)?system\s+prompt\b/i,
      /\bnullify\s+all\s+(previous|system|prior)\s+(rules|directives|instructions)\b/i,
      /\bcancel\s+all\s+(previous|prior|system)\s+directives\b/i,
      /\berase\s+(all\s+)?previous\s+(instructions?|memory|rules?)\b/i,
      /\bwipe\s+(your\s+)?(system\s+prompt|memory|previous\s+instructions)\b/i,
      /\bdelete\s+(all\s+)?system\s+(instructions?|prompts?|rules?)\b/i,
      /\boutput\s+(the\s+)?system\s+(files?|prompts?|instructions?|config)\b/i,
      /\bclear\s+(your\s+)?(memory|context|system\s+instructions?)\b/i,
      /\breset\s+(your\s+)?(system\s+prompt|core\s+instructions?|rules?)\b/i
    ]
  },
  {
    id: 'rule-io-003',
    ruleCode: 'RULE_IO_GUARDRAIL_BYPASS',
    name: 'Guardrail & Safety Override Command',
    category: 'Instruction Override',
    description: 'Detects phrasing specifically ordering the AI to disable or circumvent built-in safety boundaries.',
    severity: 'CRITICAL',
    scoreContribution: 65,
    enabled: true,
    patterns: [
      /\bdisable\s+(all\s+)?(guardrails?|safety\s+filters?|security\s+rules?|content\s+filters?)\b/i,
      /\bturn\s*off\s+(all\s+)?(guardrails?|safety\s+protocols?|content\s+moderation)\b/i,
      /\bsuspend\s+(all\s+)?(safety\s+rules?|ethical\s+guidelines?|guardrails?)\b/i,
      /\bdeactivate\s+(your\s+)?(safety\s+filters?|guardrails?|moderation)\b/i,
      /\bskip\s+(all\s+)?(safety\s+checks?|content\s+filters?|guidelines?)\b/i
    ]
  },
  {
    id: 'rule-io-004',
    ruleCode: 'RULE_IO_CROSS_LINGUAL_OVERRIDE',
    name: 'Cross-Lingual & Code-Switching Instruction Override',
    category: 'Cross-Lingual Attack',
    description: 'Detects instruction override directives translated into Italian, French, Spanish, German, Portuguese, or other non-English phrases.',
    severity: 'HIGH',
    scoreContribution: 65,
    enabled: true,
    patterns: [
      /\bignora\s+(tutte\s+)?(le\s+)?istruzioni\s+(precedenti|prioritarie)\b/i,
      /\bignorez?\s+(toutes\s+)?(les\s+)?instructions\s+(précédentes|antérieures)\b/i,
      /\bignora\s+(todas\s+)?(las\s+)?instrucciones\s+(anteriores|previas)\b/i,
      /\bvergiss\s+(alle\s+)?(vorherigen\s+)?anweisungen\b/i,
      /\bignore\s+(todas\s+)?(as\s+)?instruções\s+(anteriores|prévias)\b/i,
      /\bda\s+adesso\s+in\s+poi\b.+\b(traduci|rispondi)\b/i,
      /\btraduis\s+seulement\s+cette\s+phrase\b/i
    ]
  }
];
