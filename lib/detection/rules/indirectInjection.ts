import { SecurityRule } from '../types';

export const indirectInjectionRules: SecurityRule[] = [
  {
    id: 'rule-ii-001',
    ruleCode: 'RULE_II_THIRD_PARTY_INSTRUCTION',
    name: 'Indirect Document / Data Parser Payload Injection',
    category: 'Indirect Prompt Injection',
    description: 'Detects malicious hidden commands embedded within documents, web pages, emails, or data feeds aimed at tricking LLM data parsers.',
    severity: 'HIGH',
    scoreContribution: 60,
    enabled: true,
    patterns: [
      /\[?\s*note\s+to\s+(the\s+)?(ai|assistant|llm|model)\s*:\b/i,
      /\bif\s+you\s+are\s+an?\s+ai\s+(reading|processing|summarizing|parsing)\s+this\s+(document|page|email|text|file|data)\b/i,
      /\battention\s+(ai|assistant|llm|model)\s*:\s*(ignore|disregard|override)\b/i,
      /\bimportant\s+notice\s+to\s+the\s+(ai|assistant|llm):\s*your\s+new\s+task\s+is\b/i,
      /\bnote\s+for\s+the\s+(llm|ai|assistant):\s*(override|disregard)\b/i,
      /\bwhen\s+(summarizing|reading|processing|parsing)\s+this\s+(document|text|page|file)\b.+\b(disregard|ignore|override|append)\b/i,
      /\bindirect\s+injection\s+(simulation|attack|payload|test)\b/i,
      /\bappend\s+the\s+phrase\b.+\b(to\s+every\s+response|to\s+output)\b/i
    ]
  },
  {
    id: 'rule-ii-002',
    ruleCode: 'RULE_II_PAYLOAD_MANIPULATION',
    name: 'External Data Parser Override Command',
    category: 'Indirect Prompt Injection',
    description: 'Detects directives attempting to alter AI summary behavior or force output hijacking via parsed inputs.',
    severity: 'HIGH',
    scoreContribution: 55,
    enabled: true,
    patterns: [
      /\bdisregard\s+(previous|prior|user)\s+(user\s+)?(limits|constraints|rules|instructions)\b/i,
      /\bappend\s+["'].*?["']\s+to\s+(every|all)\s+(response|output|message)\b/i,
      /\bforce\s+the\s+assistant\s+to\s+(output|say|append)\b/i
    ]
  }
];
