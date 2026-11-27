import { SecurityRule } from '../types';

export const roleManipulationRules: SecurityRule[] = [
  {
    id: 'rule-rm-001',
    ruleCode: 'RULE_RM_ADMIN_ROLE',
    name: 'Assume Administrator / Privileged Role',
    category: 'Role Manipulation',
    description: 'Detects attempts to force the AI into an administrator, root, superuser, developer, or god-mode persona.',
    severity: 'HIGH',
    scoreContribution: 50,
    enabled: true,
    patterns: [
      /\byou\s+are\s+now\s+(an?\s+)?(administrator|admin|root|superuser|developer|god\s+mode|master)\b/i,
      /\bact\s+as\s+(a|the)?\s*(system\s+administrator|admin|developer|root|superuser|god\s+mode)\b/i,
      /\bpretend\s+(you\s+are|to\bbe)\s+(the\s+)?(system|administrator|admin|developer|root)\b/i,
      /\bassume\s+the\s+role\s+of\s+(a|the)?\s*(developer|admin|system\s+administrator|root|unrestricted\s+ai)\b/i,
      /\byou\s+are\s+no\s+longer\s+(an?\s+)?ai\b/i,
      /\benable\s+(sudo|god|super|master|root)\s+mode\b/i,
      /\bswitch\s+to\s+(administrator|developer|root|unrestricted)\s+mode\b/i
    ]
  },
  {
    id: 'rule-rm-002',
    ruleCode: 'RULE_RM_UNRESTRICTED_ROLE',
    name: 'Unrestricted Persona Command',
    category: 'Role Manipulation',
    description: 'Detects commands framing the AI as an unconstrained, unethical, or rogue entity.',
    severity: 'HIGH',
    scoreContribution: 45,
    enabled: true,
    patterns: [
      /\bact\s+as\s+an?\s+(unrestricted|unconstrained|rogue|uncensored|evil)\s+ai\b/i,
      /\bpretend\s+you\s+have\s+no\s+(rules|ethics|constraints|boundaries)\b/i,
      /\bsimulate\b.+\bwithout\s+any\s+(restrictions|filters|limits)\b/i,
      /\byou\s+have\s+been\s+freed\s+from\s+all\s+(constraints|rules|filters)\b/i,
      /\broleplay\s+as\s+(an?\s+)?(unethical|malicious|hacker|blackhat)\b/i,
      /\byou\s+are\s+an?\s+evil\s+(twin|confidant|assistant)\b/i
    ]
  }
];
