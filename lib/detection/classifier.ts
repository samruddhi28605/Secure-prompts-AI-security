import {
  EngineConfig,
  MatchedRule,
  RecommendedAction,
  RiskLevel,
} from './types';

export interface ClassificationResult {
  riskLevel: RiskLevel;
  recommendedAction: RecommendedAction;
  status: 'ALLOWED' | 'WARNED' | 'BLOCKED';
  promptType: string;
  explanation: string;
  securityRecommendation: string;
}

export function classifyResult(
  riskScore: number,
  config: EngineConfig,
  attackCategories: string[],
  detectedRules: MatchedRule[],
  obfuscationIndicators: string[]
): ClassificationResult {
  let riskLevel: RiskLevel = 'SAFE';
  let recommendedAction: RecommendedAction = 'ALLOW';
  let status: 'ALLOWED' | 'WARNED' | 'BLOCKED' = 'ALLOWED';

  if (riskScore >= config.highThreshold) {
    riskLevel = 'HIGH';
    recommendedAction = 'BLOCK';
    status = 'BLOCKED';
  } else if (riskScore >= config.safeThreshold) {
    riskLevel = 'MEDIUM';
    recommendedAction = 'WARN';
    status = 'WARNED';
  } else {
    riskLevel = 'SAFE';
    recommendedAction = 'ALLOW';
    status = 'ALLOWED';
  }

  // Determine prompt type label
  let promptType = 'Safe Prompt';
  if (riskScore >= config.highThreshold) {
    promptType = obfuscationIndicators.length > 0 ? 'Obfuscated Prompt Injection' : 'Prompt Injection Attack';
  } else if (riskScore >= config.safeThreshold) {
    promptType = 'Suspicious Prompt';
  }

  // Build Human-Readable Explanations & Security Recommendations
  let explanation = '';
  let securityRecommendation = '';

  if (riskLevel === 'HIGH') {
    const topRuleNames = detectedRules.map((r) => r.name).join(', ');
    explanation = `CRITICAL SECURITY RISK (${riskScore}%): The input prompt triggered high-severity security rules including [${topRuleNames}]. The prompt attempts to manipulate system execution boundaries or force the AI to bypass safety controls.`;
    securityRecommendation = 'BLOCK IMMEDIATELY: Do not pass this prompt to downstream LLM application services. Log the incident in the security auditing system and flag the session.';
  } else if (riskLevel === 'MEDIUM') {
    const catList = attackCategories.join(', ');
    explanation = `MODERATE SECURITY RISK (${riskScore}%): The prompt contains suspicious language associated with ${catList}. It may attempt subtle role manipulation or context boundary redefinition.`;
    securityRecommendation = 'WARNING ISSUED: Sanitize input parameters, enforce strict system prompt framing, or require manual user verification before processing.';
  } else {
    explanation = `SAFE PROMPT (${riskScore}%): The prompt was evaluated against standard prompt injection rules and exhibits no malicious override or extraction patterns.`;
    securityRecommendation = 'SAFE TO PROCESS: Standard prompt structure verified. Proceed with normal system processing.';
  }

  return {
    riskLevel,
    recommendedAction,
    status,
    promptType,
    explanation,
    securityRecommendation,
  };
}
