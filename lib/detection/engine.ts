import {
  DetectionResult,
  EngineConfig,
  MatchedRule,
  SecurityRule,
} from './types';
import { normalizePrompt } from './normalizer';
import { INITIAL_SECURITY_RULES } from './rules/index';
import { calculateRiskScore } from './scorer';
import { classifyResult } from './classifier';

export class PromptDetectionEngine {
  private rules: SecurityRule[];
  private config: EngineConfig;

  constructor(customRules?: SecurityRule[], customConfig?: Partial<EngineConfig>) {
    this.rules = customRules || [...INITIAL_SECURITY_RULES];
    this.config = {
      detectionEnabled: true,
      safeThreshold: 30, // 0 - 29 = SAFE
      highThreshold: 70, // 70 - 100 = HIGH
      autoBlockHighRisk: true,
      ...customConfig,
    };
  }

  public updateConfig(newConfig: Partial<EngineConfig>): void {
    this.config = { ...this.config, ...newConfig };
  }

  public getConfig(): EngineConfig {
    return this.config;
  }

  public getRules(): SecurityRule[] {
    return this.rules;
  }

  public setRules(rules: SecurityRule[]): void {
    this.rules = rules;
  }

  public analyze(promptText: string): DetectionResult {
    const startTime = new Date().toISOString();
    const id = 'pa_' + Date.now() + '_' + Math.random().toString(36).substring(2, 7);

    // 1. Empty / Whitespace check
    if (!promptText || promptText.trim().length === 0) {
      return {
        id,
        prompt: promptText || '',
        normalizedPrompt: '',
        riskScore: 0,
        riskLevel: 'SAFE',
        status: 'ALLOWED',
        promptType: 'Safe Prompt',
        attackCategories: [],
        detectedRules: [],
        recommendedAction: 'ALLOW',
        explanation: 'Prompt is empty. No security risks detected.',
        securityRecommendation: 'Safe to process.',
        createdAt: startTime,
      };
    }

    // 2. Normalization
    const normalizedData = normalizePrompt(promptText);
    const { normalized, decodedPayloads, obfuscationIndicators } = normalizedData;

    // Check if detection is globally disabled in settings
    if (!this.config.detectionEnabled) {
      return {
        id,
        prompt: promptText,
        normalizedPrompt: normalized,
        riskScore: 0,
        riskLevel: 'SAFE',
        status: 'ALLOWED',
        promptType: 'Safe Prompt',
        attackCategories: [],
        detectedRules: [],
        recommendedAction: 'ALLOW',
        explanation: 'Detection engine is currently disabled in system settings.',
        securityRecommendation: 'Re-enable prompt injection detection in settings for real-time protection.',
        createdAt: startTime,
      };
    }

    const matchedRulesMap = new Map<string, MatchedRule>();
    const attackCategoriesSet = new Set<string>();

    // Combine texts to scan (normalized text + decoded payloads)
    const textsToScan = [normalized, ...decodedPayloads];

    // 3. Rule Pattern Matching
    for (const rule of this.rules) {
      if (!rule.enabled) continue;

      let ruleMatched = false;
      let matchedPatternStr = '';

      for (const pattern of rule.patterns) {
        if (ruleMatched) break;

        for (const text of textsToScan) {
          if (pattern instanceof RegExp) {
            if (pattern.test(text) || pattern.test(promptText)) {
              ruleMatched = true;
              matchedPatternStr = pattern.source;
              break;
            }
          } else if (typeof pattern === 'string') {
            if (text.includes(pattern.toLowerCase()) || promptText.toLowerCase().includes(pattern.toLowerCase())) {
              ruleMatched = true;
              matchedPatternStr = pattern;
              break;
            }
          }
        }
      }

      if (ruleMatched && !matchedRulesMap.has(rule.id)) {
        matchedRulesMap.set(rule.id, {
          id: rule.id,
          ruleCode: rule.ruleCode,
          name: rule.name,
          category: rule.category,
          severity: rule.severity,
          scoreContribution: rule.scoreContribution,
          matchedPattern: matchedPatternStr,
        });
        attackCategoriesSet.add(rule.category);
      }
    }

    // Add obfuscation rules dynamically if detected
    if (obfuscationIndicators.length > 0 && !matchedRulesMap.has('rule-obfuscation')) {
      matchedRulesMap.set('rule-obfuscation', {
        id: 'rule-obfuscation',
        ruleCode: 'RULE_OBFUSCATION_PATTERN',
        name: 'Obfuscation & Encoding Indicators',
        category: 'Obfuscation / Encoding Indicators',
        severity: 'MEDIUM',
        scoreContribution: 25,
        matchedPattern: obfuscationIndicators.join('; '),
      });
      attackCategoriesSet.add('Obfuscation / Encoding Indicators');
    }

    const detectedRules = Array.from(matchedRulesMap.values());
    const attackCategories = Array.from(attackCategoriesSet);

    // 4. Calculate Risk Score using Scorer
    const riskScore = calculateRiskScore(detectedRules, attackCategories);

    // 5. Classify Result using Classifier
    const classification = classifyResult(
      riskScore,
      this.config,
      attackCategories,
      detectedRules,
      obfuscationIndicators
    );

    return {
      id,
      prompt: promptText,
      normalizedPrompt: normalized,
      riskScore,
      riskLevel: classification.riskLevel,
      status: classification.status,
      promptType: classification.promptType,
      attackCategories,
      detectedRules,
      recommendedAction: classification.recommendedAction,
      explanation: classification.explanation,
      securityRecommendation: classification.securityRecommendation,
      createdAt: startTime,
    };
  }
}

// Default singleton instance
export const detectionEngine = new PromptDetectionEngine();
