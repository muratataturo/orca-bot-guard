import type { AuditRecord, AuditStats, GuardConfig } from './state-audit.mjs'

export interface BotContext {
  isBot: boolean
  botName: string
  botDir: string
  reason: string
}

export interface MemoryFinding {
  file: string
  ruleIds: string[]
  labels: string[]
}

export interface BotInfo {
  id: string
  name: string
  agent: string
  dir: string
  provisioned: boolean
  memoryIssues: number
  memoryFindings: MemoryFinding[]
}

export interface HookStatus {
  agent: string
  path: string
  installed?: boolean
  ok?: boolean
}

export interface HostSummary {
  version: string
  guardDir: string
  config: GuardConfig
  hooks?: HookStatus[]
  hooksSynced?: HookStatus[]
  bots: BotInfo[]
  memoryFindings: Array<MemoryFinding & { botName: string }>
  stats: AuditStats
  recentAudit: AuditRecord[]
  syncedAt?: number
  checkedAt?: number
}

export declare function resolveBotContext(input?: {
  cwd?: string
  workspacePaths?: string[]
  env?: Record<string, string | undefined>
  homeDir?: string
}): BotContext

export declare function listOrcaBots(homeDir?: string): BotInfo[]
export declare function scanBotMemoryDir(botDir: string, config?: Partial<GuardConfig>): MemoryFinding[]
export declare function provisionBotFolder(botDir: string, options?: { config?: Partial<GuardConfig> }): { ok: boolean; botDir: string }
export declare function installRuntimeAndShims(options: { pluginRoot?: string; homeDir?: string }): { guardDir: string; runnerPath: string; shimsDir: string }
export declare function installGlobalHooks(options: { runnerPath: string; homeDir?: string }): HookStatus[]
export declare function uninstallGlobalHooks(homeDir?: string): { removed: string[] }
export declare function syncHostEnvironment(options?: { pluginRoot?: string; homeDir?: string; settings?: Partial<GuardConfig> }): HostSummary
export declare function getHostSummary(homeDir?: string): HostSummary
