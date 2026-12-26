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
  updatedAt: number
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
  ruleIds: string[]
  summary: string
  sessionLockedDown: boolean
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
export declare function clearAllLockdowns(homeDir?: string): { cleared: number }
export declare function appendAudit(entry: Partial<AuditRecord>, homeDir?: string): AuditRecord
export declare function readRecentAudit(limit?: number, homeDir?: string): AuditRecord[]
export declare function getAuditStats(homeDir?: string): AuditStats
export declare function verifyAuditFile(homeDir?: string, customPath?: string): AuditVerifyResult
