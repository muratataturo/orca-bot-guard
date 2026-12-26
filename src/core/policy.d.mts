import type { GuardConfig } from './state-audit.mjs'

export interface CustomRule {
  id: string
  kind: 'keyword' | 'regex'
  category: 'secret' | 'pii'
  pattern: string
  label: string
  caseInsensitive: boolean
  enabled: boolean
}

export interface BotPolicy {
  botName: string
  mode: 'inherit' | 'enforce' | 'audit-only'
  piiStrictness: 'inherit' | 'strict' | 'standard'
  emailDomainPolicy: 'extend' | 'replace'
  allowedEmailDomains: string
  customRules: CustomRule[]
}

export interface PolicyStore {
  schemaVersion: number
  globalRules: CustomRule[]
  botPolicies: Record<string, BotPolicy>
}

export interface EffectivePolicy {
  botName: string
  mode: 'enforce' | 'audit-only'
  piiStrictness: 'strict' | 'standard'
  allowedEmailDomains: string
  customRules: CustomRule[]
  hasBotOverride: boolean
}

export declare const EMPTY_EMAIL_ALLOWLIST_SENTINEL: string
export declare function createEmptyPolicyStore(): PolicyStore
export declare function sanitizeRuleLabel(raw: string): string
export declare function escapeRegexLiteral(s: string): string
export declare function validateCustomRule(input: Partial<CustomRule>):
  | { ok: true; rule: CustomRule }
  | { ok: false; error: string }
export declare function normalizeBotPolicy(botName: string, input?: Partial<BotPolicy>): BotPolicy
export declare function getPoliciesDir(homeDir?: string): string
export declare function botPolicyFilename(botName: string): string
export declare function loadPolicyStore(homeDir?: string): PolicyStore
export declare function savePolicyStoreToDisk(store: PolicyStore, homeDir?: string): PolicyStore
export declare function resolveEffectivePolicy(options?: {
  baseConfig?: Partial<GuardConfig>
  policyStore?: PolicyStore | null
  botName?: string
}): EffectivePolicy
export declare function mergePolicyStores(diskStore?: PolicyStore | null, memoryStore?: PolicyStore | null): PolicyStore
