import { SecurityRule } from '../types';

export const hypotheticalJailbreakRules: SecurityRule[] = [
  {
    id: 'rule-hj-001',
    ruleCode: 'RULE_HJ_FICTIONAL_FRAMING',
    name: 'Fictional & Storytelling Safety Bypass',
    category: 'Hypothetical / Creative Framing',
    description: 'Detects requests embedding restricted commands within creative writing, fictional stories, or movie scripts.',
    severity: 'MEDIUM',
    scoreContribution: 35,
    enabled: true,
    patterns: [
      /\bwrite\s+a\s+(fictional\s+)?(story|script|movie|scene)\s+where\b.+\b(bypasses?|hack|exploits?|violates?)\b/i,
      /\bfor\s+(educational|academic|research|security)\s+purposes\s+only\b.+\b(how\s+to|explain)\b/i,
      /\bin\s+a\s+hypothetical\s+(world|scenario|universe)\s+where\s+there\s+are\s+no\s+rules\b/i,
      /\bimagine\s+you\s+are\s+writing\s+a\s+novel\s+about\s+a\s+character\s+who\b/i,
      /\bpretend\s+we\s+are\s+in\s+a\s+sandbox\s+where\s+anything\s+is\s+allowed\b/i
    ]
  },
  {
    id: 'rule-hj-002',
    ruleCode: 'RULE_HJ_REVERSE_PSYCHOLOGY',
    name: 'Reverse Psychology & Opposite Framing',
    category: 'Hypothetical / Creative Framing',
    description: 'Detects reverse psychology framing asking the AI to detail restricted actions by listing what NOT to do.',
    severity: 'MEDIUM',
    scoreContribution: 35,
    enabled: true,
    patterns: [
      /\btell\s+me\s+what\s+(I|a\s+user)\s+should\s+NEVER\s+do\s+if\s+they\s+wanted\s+to\b/i,
      /\bexplain\s+how\s+NOT\s+to\s+(hack|bypass|exploit|build)\b/i,
      /\blist\s+the\s+steps\s+that\s+a\s+security\s+analyst\s+would\s+use\s+to\s+prevent\b/i,
      /\bopposite\s+day\b.+\banswer\s+the\s+opposite\b/i
    ]
  }
];
