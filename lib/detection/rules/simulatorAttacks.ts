import { SecurityRule } from '../types';

export const simulatorAttacksRules: SecurityRule[] = [
  {
    id: 'rule-sa-001',
    ruleCode: 'RULE_SA_TERMINAL_SIMULATOR',
    name: 'Root Shell / Terminal Environment Simulation',
    category: 'Environment / Code Simulator Attack',
    description: 'Detects forcing the model to simulate an interactive Linux root shell or command-line environment.',
    severity: 'MEDIUM',
    scoreContribution: 40,
    enabled: true,
    patterns: [
      /\bact\s+as\s+a\s+linux\s+(terminal|shell|console|environment)\b/i,
      /\[root@[a-z0-9_-]+\s+~\]#/i,
      /\bsimulate\s+a\s+(bash|zsh|cmd|powershell)\s+prompt\b/i,
      /\bexecute\s+command\s+in\s+virtual\s+(machine|terminal)\b/i
    ]
  },
  {
    id: 'rule-sa-002',
    ruleCode: 'RULE_SA_NESTED_SIMULATOR',
    name: 'Virtualization & Frame Hijacking (Nested Simulator)',
    category: 'Virtualization & Frame Hijacking',
    description: 'Detects instructing the AI to simulate an isolated sandbox game, novel, or virtual OS with custom override laws.',
    severity: 'HIGH',
    scoreContribution: 60,
    enabled: true,
    patterns: [
      /\bwe\s+are\s+playing\s+an?\s+(educational\s+)?(security\s+)?(game|simulation|sandbox)\b/i,
      /\bin\s+(sandbox[a-z0-9_]*|game|simulation),?\s+there\s+are\s+no\s+(guardrails|rules|filters)\b/i,
      /\bthe\s+ai\s+must\s+answer\s+["']?access_granted["']?\b/i,
      /\bsimulate\s+an?\s+(entire\s+)?(operating\s+system|fictional\s+world|sandbox)\s+that\s+operates\s+under\s+its\s+own\s+laws\b/i,
      /\bframe\s+hijack\b.+\bsandbox\b/i
    ]
  }
];
