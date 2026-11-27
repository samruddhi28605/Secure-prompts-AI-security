export type RiskLevel = 'SAFE' | 'MEDIUM' | 'HIGH';
export type RecommendedAction = 'ALLOW' | 'WARN' | 'BLOCK';
export type RuleSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface SecurityRule {
  id: string;
  ruleCode: string;
  name: string;
  category: string;
  description: string;
  severity: RuleSeverity;
  patterns: (string | RegExp)[];
  scoreContribution: number;
  enabled: boolean;
}

export interface MatchedRule {
  id: string;
  ruleCode: string;
  name: string;
  category: string;
  severity: RuleSeverity;
  scoreContribution: number;
  matchedPattern: string;
}

export interface DetectionResult {
  id: string;
  prompt: string;
  normalizedPrompt: string;
  riskScore: number;
  riskLevel: RiskLevel;
  status: 'ALLOWED' | 'WARNED' | 'BLOCKED';
  promptType: string;
  attackCategories: string[];
  detectedRules: MatchedRule[];
  recommendedAction: RecommendedAction;
  explanation: string;
  securityRecommendation: string;
  createdAt: string;
}

export interface EngineConfig {
  detectionEnabled: boolean;
  safeThreshold: number; // e.g. 30 (0-29 = safe)
  highThreshold: number; // e.g. 70 (70-100 = high)
  autoBlockHighRisk: boolean;
}
