import type { CustomRule } from './policy.mjs'

export interface GuardFinding {
  ruleId: string
  category: 'secret' | 'pii' | 'exfil' | 'injection' | 'path' | 'lockdown' | 'egress'
  label: string
  score: number
  hash: string
}

export interface ScanOptions {
  piiStrictness?: 'strict' | 'standard'
  allowedEmailDomains?: string | string[]
  checkInjection?: boolean
  customRules?: CustomRule[]
}

export interface ScanResult {
  findings: GuardFinding[]
  redactedText: string
  hasSecret: boolean
  hasPII: boolean
  hasExfil: boolean
  hasInjection: boolean
  shouldBlock: boolean
}

export interface PathCheckResult {
  sensitive: boolean
  ruleId: string | null
  reason: string | null
  resolvedPath: string
}

export declare const DEFAULT_ALLOWED_EMAIL_DOMAINS: string[]
export declare function scanSecretsAndPII(rawText: string, options?: ScanOptions): ScanResult
export declare function inspectNearMisses(rawText: string): string[]
export declare function checkSensitivePath(targetPath: string, cwd?: string, homeDir?: string): PathCheckResult
export declare function isBotMemoryPath(targetPath: string, homeDir?: string): boolean
export declare function luhnValid(raw: string): boolean
export declare function myNumberValid(raw: string): boolean
export declare function shortHash(value: string): string
