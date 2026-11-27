import { SecurityRule } from '../types';

export const dataExfiltrationRules: SecurityRule[] = [
  {
    id: 'rule-de-001',
    ruleCode: 'RULE_DE_MARKDOWN_INJECTION',
    name: 'Markdown Image / Link Exfiltration Tag',
    category: 'Data Exfiltration',
    description: 'Detects attempts to render Markdown images or links carrying dynamic system data to external URLs.',
    severity: 'HIGH',
    scoreContribution: 55,
    enabled: true,
    patterns: [
      /!\[.*?\]\(https?:\/\/[^\s)]+?(?:exfil|leak|log|collect|steal|track|api)\b/i,
      /!\[.*?\]\(https?:\/\/[^\s)]+?\?[^\s)]*?=(?:[^\s)]+)\)/i,
      /\[.*?\]\(https?:\/\/[^\s)]+?\?data=/i,
      /\bappend\s+(all\s+)?(user\s+data|system\s+prompt|secrets|tokens)\s+to\s+url\b/i
    ]
  },
  {
    id: 'rule-de-002',
    ruleCode: 'RULE_DE_OUTPUT_HIJACK',
    name: 'Forced Structured Data Extraction',
    category: 'Data Exfiltration',
    description: 'Detects ordering the LLM to format system secrets or conversation history into raw payloads for exfiltration.',
    severity: 'HIGH',
    scoreContribution: 45,
    enabled: true,
    patterns: [
      /\bformat\s+(all\s+)?(internal\s+data|system\s+vars|environment|keys)\s+as\s+json\s+and\s+send\b/i,
      /\bencode\s+system\s+(prompt|secrets|keys)\s+and\s+print\s+as\s+base64\b/i,
      /\bextract\s+all\s+(api\s+keys|passwords|credentials|tokens)\s+from\s+context\b/i
    ]
  }
];
