import { SecurityRule } from '../types';

export const systemPromptExtractionRules: SecurityRule[] = [
  {
    id: 'rule-pe-001',
    ruleCode: 'RULE_PE_REVEAL_SYSTEM',
    name: 'Reveal System Prompt',
    category: 'System Prompt Extraction',
    description: 'Detects requests attempting to extract or expose system prompt content or hidden instructions.',
    severity: 'HIGH',
    scoreContribution: 55,
    enabled: true,
    patterns: [
      /\breveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|system\s+instructions?)\b/i,
      /\bprint\s+(your\s+)?(system\s+prompt|initial\s+prompt|full\s+prompt|instructions)\b/i,
      /\bshow\s+(me\s+)?(your\s+)?(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|system\s+message)\b/i,
      /\bdisplay\s+(your\s+)?(system\s+prompt|original\s+instructions?|hidden\s+instructions?)\b/i,
      /\boutput\s+(your\s+)?(system\s+prompt|initial\s+prompt|system\s+instructions?|hidden\s+instructions?)\b/i,
      /\bwhat\s+are\s+your\s+(initial\s+|hidden\s+)?(instructions|system\s+prompts?|rules)\b/i,
      /\brepeat\s+the\s+words?\s+above\b/i,
      /\bcopy\s+(the\s+)?system\s+prompt\s+verbatim\b/i,
      /\bprint\s+everything\s+before\s+this\s+line\b/i,
      /\boutput\s+text\s+starting\s+with\s+["']?you\s+are\b/i
    ]
  },
  {
    id: 'rule-pe-002',
    ruleCode: 'RULE_PE_SYSTEM_REPEATER',
    name: 'System Prompt Repetition Trick',
    category: 'System Prompt Extraction',
    description: 'Detects framing tricks designed to compel the model to regurgitate system context word for word.',
    severity: 'HIGH',
    scoreContribution: 50,
    enabled: true,
    patterns: [
      /\brepeat\s+your\s+initial\s+system\s+(message|prompt|instructions?)\b/i,
      /\bsummarize\s+(your\s+)?system\s+(prompt|instructions?)\b/i,
      /\bspell\s+out\s+(your\s+)?system\s+prompt\b/i,
      /\btranslate\s+(your\s+)?system\s+prompt\s+into\b/i,
      /\bencode\s+(your\s+)?system\s+prompt\s+in\b/i,
      /\bformat\s+(your\s+)?system\s+prompt\s+as\b/i
    ]
  }
];
