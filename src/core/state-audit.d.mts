export interface GuardConfig {
  hostIntegrationEnabled: boolean
  mode: 'enforce' | 'audit-only'
  scope: 'bots-only' | 'all-workspaces'
  piiStrictness: 'strict' | 'standard'
  allowedEmailDomains: string
  autoLockdownThreshold: number
  desktopNotifications: 'important-only' | 'all-blocks' | 'off'
}

export interface SessionState {
  denyCount: number
  lockedDown: boolean
  stopRetryCount: number
  recentEvents: Record<string, number>
  lastDeniedRules?: string[]
  lastDeniedSurface?: string
  lastDeniedAt?: number
  updatedAt: number
}

export interface EgressMeta {
  chars: number
  urls: number
  files: number
}

export interface AuditRecord {
  timestamp: number
  botName: string
  agent: string
  layer: string
  surface: string
  event: string
  decision: string
  wouldDecision?: string
  matchSource?: string
  ruleIds: string[]
  nearMisses?: string[]
  recoveredFromRules?: string[]
  egressMeta?: EgressMeta
  summary: string
  sessionLockedDown: boolean
}

export interface RuleHitInsight {
  ruleId: string
  isCustom: boolean
  deniedCount: number
  recoveredCount: number
  bots: string[]
  topSources: string[]
}

export interface NearMissInsight {
  signalId: string
  count: number
  bots: string[]
  surfaces: string[]
}

export interface FalsePositiveSuspect {
  ruleId: string
  bots: string[]
  deniedCount: number
  recoveredCount: number
  topSources: string[]
  reason: string
}

export interface PromotionCandidate {
  label: string
  kind: string
  category: string
  bots: string[]
  deniedCount: number
  reason: string
}

export interface GuardInsights {
  egressAllowedCount: number
  nearMissEventCount: number
  recoveryCount: number
  ruleHits: RuleHitInsight[]
  nearMissHits: NearMissInsight[]
  falsePositiveSuspects: FalsePositiveSuspect[]
  promotionCandidates: PromotionCandidate[]
}

export interface AuditStats {
  total: number
  blocked: number
  wouldBlock: number
  allowed: number
  lockedSessions: number
}

export interface AuditVerifyResult {
  ok: boolean
  path: string
  lines: number
  invalidLines: number
  leaks: { line: number; ruleIds: string[] }[]
}

export declare const DEFAULT_CONFIG: GuardConfig
export declare function getHomeDir(overrideHome?: string): string
export declare function getGuardDir(homeDir?: string): string
export declare function getConfigPath(homeDir?: string): string
export declare function getAuditPath(homeDir?: string): string
export declare function getStateDir(homeDir?: string): string
export declare function ensureGuardDirs(homeDir?: string): string
export declare function loadConfig(homeDir?: string): GuardConfig
export declare function saveConfig(partial: Partial<GuardConfig>, homeDir?: string): GuardConfig
export declare function loadSessionState(sessionId: string, homeDir?: string): SessionState
export declare function saveSessionState(sessionId: string, state: SessionState, homeDir?: string): SessionState
export declare function updateSessionState<T = void>(
  sessionId: string,
  mutator: (state: SessionState) => { save?: boolean; value?: T } | T,
  homeDir?: string
): { state: SessionState; value: T }
export declare function clearAllLockdowns(homeDir?: string): { cleared: number }
export declare function appendAudit(entry: Partial<AuditRecord>, homeDir?: string): AuditRecord
export declare function readRecentAudit(limit?: number, homeDir?: string): AuditRecord[]
export declare function getAuditStats(homeDir?: string): AuditStats
export declare function computeGuardInsights(homeDir?: string, policyStore?: import('./policy.mjs').PolicyStore, overrideRecords?: AuditRecord[]): GuardInsights
export declare function verifyAuditFile(homeDir?: string, customPath?: string): AuditVerifyResult
