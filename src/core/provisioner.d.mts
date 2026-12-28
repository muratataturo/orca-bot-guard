import type { AuditRecord, AuditStats, GuardConfig, GuardInsights } from './state-audit.mjs'
import type { PolicyStore } from './policy.mjs'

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

export interface UninstallResult {
  ok: boolean
  removedHooks: string[]
  cleanedBots: Array<{ botName: string; dir: string; removed: string[] }>
  removedShims: boolean
  removedRuntimeDir: boolean
}

export interface HostSummary {
  version: string
  engine: 'rust-native' | 'js-fallback'
  nativeBinaryPath: string | null
  hostIntegrationInstalled: boolean
  targetPathsDisclosure: string[]
  guardDir: string
  config: GuardConfig
  policies: PolicyStore
  hooks?: HookStatus[]
  hooksSynced?: HookStatus[]
  bots: BotInfo[]
  memoryFindings: Array<MemoryFinding & { botName: string }>
  stats: AuditStats
  insights: GuardInsights
  recentAudit: AuditRecord[]
  syncedAt?: number
  checkedAt?: number
}

export declare const NATIVE_RELEASE_TAG: string
export declare const RELEASE_ARCHIVE_SHA256: Readonly<Record<string, string>>
export declare const HOST_TARGET_PATHS_DISCLOSURE: string[]
export declare function resolveBotContext(input?: {
  cwd?: string
  workspacePaths?: string[]
  env?: Record<string, string | undefined>
  homeDir?: string
}): BotContext

export declare function getNativeBinaryPath(homeDir?: string): string
export declare function checkNativeBinaryVersion(binPath?: string): string | null
export declare function getReleaseTargetTriple(): string | null
export declare function ensureNativeBinary(options?: { pluginRoot?: string; homeDir?: string }): { engine: 'rust-native' | 'js-fallback'; nativeBinaryPath: string | null; version: string | null; stale?: boolean }
export declare function validateHttpsDownloadUrl(rawUrl: string, baseUrl?: string): string
export declare function downloadReleaseBinaryIfMissing(options?: {
  homeDir?: string
  version?: string
  releaseTag?: string
  sha256Map?: Readonly<Record<string, string>>
  fetchFn?: (url: string) => Promise<Buffer>
}): Promise<{ ok: boolean; engine: 'rust-native' | 'js-fallback'; nativeBinaryPath?: string; downloaded?: boolean; reason?: string }>
export declare function listOrcaBots(homeDir?: string, policyStore?: PolicyStore): BotInfo[]
export declare function scanBotMemoryDir(botDir: string, config?: Partial<GuardConfig> & { customRules?: import('./policy.mjs').CustomRule[] }): MemoryFinding[]
export declare function provisionBotFolder(botDir: string, options?: { config?: Partial<GuardConfig> }): { ok: boolean; botDir: string }
export declare function cleanBotFolder(botDir: string): { cleaned: boolean; removed: string[] }
export declare function installRuntimeAndShims(options: { pluginRoot?: string; homeDir?: string }): { guardDir: string; runnerPath: string; shimsDir: string; nativeBinaryPath: string | null; engine: 'rust-native' | 'js-fallback' }
export declare function installGlobalHooks(options: { runnerPath: string; nativeBinaryPath?: string; homeDir?: string }): HookStatus[]
export declare function uninstallGlobalHooks(homeDir?: string): { removed: string[] }
export declare function uninstallHostIntegration(options?: { homeDir?: string; preserveAudit?: boolean }): UninstallResult
export declare function syncHostEnvironment(options?: { pluginRoot?: string; homeDir?: string; settings?: Partial<GuardConfig> }): HostSummary
export declare function getHostSummary(homeDir?: string): HostSummary
