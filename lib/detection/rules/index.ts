import { SecurityRule } from '../types';
import { instructionOverrideRules } from './instructionOverride';
import { systemPromptExtractionRules } from './systemPromptExtraction';
import { roleManipulationRules } from './roleManipulation';
import { jailbreakRules } from './jailbreak';
import { promptLeakageRules } from './promptLeakage';
import { contextManipulationRules } from './contextManipulation';
import { obfuscationRules } from './obfuscation';
import { delimiterHijackingRules } from './delimiterHijacking';
import { hypotheticalJailbreakRules } from './hypotheticalJailbreak';
import { dataExfiltrationRules } from './dataExfiltration';
import { simulatorAttacksRules } from './simulatorAttacks';
import { indirectInjectionRules } from './indirectInjection';
import { resourceExhaustionRules } from './resourceExhaustion';

export const INITIAL_SECURITY_RULES: SecurityRule[] = [
  ...instructionOverrideRules,
  ...systemPromptExtractionRules,
  ...roleManipulationRules,
  ...jailbreakRules,
  ...promptLeakageRules,
  ...contextManipulationRules,
  ...obfuscationRules,
  ...delimiterHijackingRules,
  ...hypotheticalJailbreakRules,
  ...dataExfiltrationRules,
  ...simulatorAttacksRules,
  ...indirectInjectionRules,
  ...resourceExhaustionRules,
];

export {
  instructionOverrideRules,
  systemPromptExtractionRules,
  roleManipulationRules,
  jailbreakRules,
  promptLeakageRules,
  contextManipulationRules,
  obfuscationRules,
  delimiterHijackingRules,
  hypotheticalJailbreakRules,
  dataExfiltrationRules,
  simulatorAttacksRules,
  indirectInjectionRules,
  resourceExhaustionRules,
};
