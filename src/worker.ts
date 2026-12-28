import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { OrcaWorkerApi } from 'orca/worker'
import './protocol.ts'
import { evaluateCommand } from './core/command-guard.mjs'
import { checkSensitivePath, inspectNearMisses, isBotMemoryPath, scanSecretsAndPII } from './core/detector.mjs'
import {
  downloadReleaseBinaryIfMissing,
  getHostSummary,
  provisionBotFolder,
  resolveBotContext,
  syncHostEnvironment,
  uninstallHostIntegration,
  type HostSummary,
  type UninstallResult
} from './core/provisioner.mjs'
import {
  createEmptyPolicyStore,
  loadPolicyStore,
  mergePolicyStores,
  normalizeBotPolicy,
  resolveEffectivePolicy,
  savePolicyStoreToDisk,
  validateCustomRule,
  type BotPolicy,
  type PolicyStore
} from './core/policy.mjs'
import {
  appendAudit,
  clearAllLockdowns,
  computeGuardInsights,
  getAuditPath,
  getGuardDir,
  getHomeDir,
  loadConfig,
  saveConfig,
  type AuditRecord,
  type EgressMeta,
  type GuardConfig
} from './core/state-audit.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_ROOT = path.resolve(__dirname, '..')
const STORAGE_AUDIT_KEY = 'worker-audit-events'
const STORAGE_POLICIES_KEY = 'guard-policies-v1'
const MAX_STORAGE_AUDIT = 40
const NOTIFICATION_COOLDOWN_MS = 30_000
const RECOVERY_WINDOW_MS = 300_000
const RE_COUNT_URL = /https?:\/\/[^\s"'<>)\]]+/gi
const IMPORTANT_NOTIFY_LAYERS = new Set(['L3-egress', 'L3-egress-file', 'L4-stop', 'L6-lockdown'])

interface WorkspaceRow {
  id: string
  hostId: string | null
  path: string
}

let watcher: fs.FSWatcher | null = null
let reconcileTimer: ReturnType<typeof setInterval> | null = null
let knownBotDirs = new Set<string>()
let cachedWorkspaces = new Map<string, WorkspaceRow>()
let cachedBotTerminalIds = new Set<string>()
let cachedTerminalPaths = new Map<string, string>()
let cachedConfig: GuardConfig = loadConfig()
let cachedPolicies: PolicyStore = createEmptyPolicyStore()
let cachedDownloadOptIn = false
let inMemoryAudit: AuditRecord[] = []
let inMemoryLastDenied = new Map<string, { rules: string[]; at: number }>()
let lastNotifyAt = new Map<string, number>()
let lastAuditFileSize = 0
let lastKnownMemAlerts = -1
let lastKnownBlocked = -1
let currentOrca: OrcaWorkerApi | null = null

function consumeWorkerRecovery(botName: string): string[] {
  const key = botName || 'agent'
  const prev = inMemoryLastDenied.get(key)
  if (prev && prev.rules.length > 0 && Date.now() - prev.at <= RECOVERY_WINDOW_MS) {
    inMemoryLastDenied.delete(key)
    return prev.rules
  }
  return []
}

function makeWorkerEgressMeta(text: string, files = 0): EgressMeta {
  const s = String(text || '')
  const m = s.match(RE_COUNT_URL)
  return { chars: Array.from(s).length, urls: m ? m.length : 0, files }
}

function isWslPath(p: string): boolean {
  const low = p.toLowerCase()
  return (
    low.startsWith('\\\\wsl.localhost\\') ||
    low.startsWith('\\\\wsl$\\') ||
    low.startsWith('//wsl.localhost/')
  )
}

function isLocalWorkspace(workspaceId: string | null): boolean {
  if (!workspaceId) return false
  const ws = cachedWorkspaces.get(workspaceId)
  if (!ws) return false
  if (ws.hostId !== 'local' && ws.hostId !== null) return false
  if (ws.path && isWslPath(ws.path)) return false
  return true
}

function isTerminalInBotScope(terminalId: string | undefined, homeDir: string): boolean {
  if (!terminalId) return false
  if (cachedBotTerminalIds.has(terminalId)) return true
  const wsPath = cachedTerminalPaths.get(terminalId)
  if (!wsPath) return false
  return resolveBotContext({ cwd: wsPath, env: process.env, homeDir }).isBot
}

function collectStrings(value: unknown, depth = 0): string {
  if (depth > 4 || value == null) return ''
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return value.map((v) => collectStrings(v, depth + 1)).join('\n')
  if (typeof value === 'object') {
    return Object.values(value as Record<string, unknown>)
      .map((v) => collectStrings(v, depth + 1))
      .join('\n')
  }
  return ''
}

interface HostSettingsRead {
  config: Partial<GuardConfig>
  enableHostIntegration: boolean
  enableNativeBinaryDownload: boolean
}

function readSettingsFromHost(orca: OrcaWorkerApi): Promise<HostSettingsRead> {
  return orca.settings
    .get()
    .then((all) => {
      const config: Partial<GuardConfig> = {}
      const enableHostIntegration = all.enableHostIntegration === true
      const enableNativeBinaryDownload = all.enableNativeBinaryDownload === true
      config.hostIntegrationEnabled = enableHostIntegration
      if (all.mode === 'enforce' || all.mode === 'audit-only') config.mode = all.mode
      if (all.scope === 'bots-only' || all.scope === 'all-workspaces') config.scope = all.scope
      if (all.piiStrictness === 'strict' || all.piiStrictness === 'standard') {
        config.piiStrictness = all.piiStrictness
      }
      if (typeof all.allowedEmailDomains === 'string') {
        config.allowedEmailDomains = all.allowedEmailDomains
      }
      if (typeof all.autoLockdownThreshold === 'number' && Number.isFinite(all.autoLockdownThreshold)) {
        config.autoLockdownThreshold = Math.max(1, Math.min(10, Math.round(all.autoLockdownThreshold)))
      }
      if (
        all.desktopNotifications === 'important-only' ||
        all.desktopNotifications === 'all-blocks' ||
        all.desktopNotifications === 'off'
      ) {
        config.desktopNotifications = all.desktopNotifications
      }
      return { config, enableHostIntegration, enableNativeBinaryDownload }
    })
    .catch(() => ({
      config: { hostIntegrationEnabled: false },
      enableHostIntegration: false,
      enableNativeBinaryDownload: false
    }))
}

async function refreshWorkspaceCache(orca: OrcaWorkerApi): Promise<void> {
  if (!orca.grantedCapabilities.includes('workspace:read')) return
  const homeDir = getHomeDir()
  try {
    const res = await orca.host.call('workspace.list', {})
    const map = new Map<string, WorkspaceRow>()
    const nextBotTerminals = new Set<string>()
    const nextTerminalPaths = new Map<string, string>()

    for (const w of res.workspaces || []) {
      const row: WorkspaceRow = { id: w.id, hostId: w.hostId ?? null, path: w.path || '' }
      map.set(w.id, row)
      const isBotWs = row.path ? resolveBotContext({ cwd: row.path, env: process.env, homeDir }).isBot : false
      if (orca.host.has('terminal.list')) {
        try {
          const tl = await orca.host.call('terminal.list', { workspaceId: w.id })
          for (const t of tl.terminals || []) {
            if (!t.id) continue
            if (row.path) nextTerminalPaths.set(t.id, row.path)
            if (isBotWs) nextBotTerminals.add(t.id)
          }
        } catch {
          // Ignore per-workspace listing errors
        }
      }
    }

    cachedWorkspaces = map
    cachedBotTerminalIds = nextBotTerminals
    cachedTerminalPaths = nextTerminalPaths
  } catch {
    // Keep previous cache
  }
}

function resolveBotNameFromPath(filePath: string, homeDir: string): string {
  if (!filePath) return ''
  const ctx = resolveBotContext({ cwd: filePath, env: process.env, homeDir })
  return ctx.isBot ? ctx.botName : ''
}

function getEffectiveHookConfig(botName: string) {
  return resolveEffectivePolicy({
    baseConfig: cachedConfig,
    policyStore: cachedPolicies,
    botName
  })
}

function persistPolicyStore(orca: OrcaWorkerApi, homeDir: string): void {
  if (orca.grantedCapabilities.includes('storage:own')) {
    void orca.storage.set(STORAGE_POLICIES_KEY, cachedPolicies as unknown as never).catch(() => {})
  }
  if (cachedConfig.hostIntegrationEnabled) {
    cachedPolicies = savePolicyStoreToDisk(cachedPolicies, homeDir)
  }
}

function maybeNotifyBlock(orca: OrcaWorkerApi, record: AuditRecord): void {
  const mode = cachedConfig.desktopNotifications || 'important-only'
  if (mode === 'off') return
  if (!orca.grantedCapabilities.includes('notifications:show')) return
  const isBlock = record.decision === 'deny' || record.decision === 'block'
  if (!isBlock) return
  if (mode === 'important-only' && !record.sessionLockedDown && !IMPORTANT_NOTIFY_LAYERS.has(record.layer)) {
    return
  }
  const key = `${record.botName}:${record.sessionLockedDown ? 'lockdown' : 'block'}`
  const now = Date.now()
  const prev = lastNotifyAt.get(key) || 0
  if (now - prev < NOTIFICATION_COOLDOWN_MS) return
  lastNotifyAt.set(key, now)

  const rules = record.ruleIds.length > 0 ? record.ruleIds.slice(0, 4).join(', ') : record.layer
  const title = record.sessionLockedDown
    ? `Orca Bot Guard — Session Locked (${record.botName})`
    : `Orca Bot Guard — Blocked (${record.botName})`
  const body = `Layer: ${record.layer} | Surface: ${record.surface} | Rules: ${rules}`
  void orca.host.call('notifications.show', { title, body }).catch(() => {})
}

function initAuditTailOffset(homeDir: string): void {
  try {
    const auditPath = getAuditPath(homeDir)
    lastAuditFileSize = fs.existsSync(auditPath) ? fs.statSync(auditPath).size : 0
  } catch {
    lastAuditFileSize = 0
  }
}

function checkNewExternalAuditEvents(orca: OrcaWorkerApi): void {
  if (!cachedConfig.hostIntegrationEnabled) return
  const homeDir = getHomeDir()
  const auditPath = getAuditPath(homeDir)
  try {
    if (!fs.existsSync(auditPath)) {
      lastAuditFileSize = 0
      return
    }
    const stat = fs.statSync(auditPath)
    if (stat.size <= lastAuditFileSize) {
      if (stat.size < lastAuditFileSize) lastAuditFileSize = stat.size
      return
    }
    const readLen = Math.min(stat.size - lastAuditFileSize, 64 * 1024)
    const start = stat.size - readLen
    const fd = fs.openSync(auditPath, 'r')
    const buf = Buffer.alloc(readLen)
    try {
      fs.readSync(fd, buf, 0, readLen, start)
    } finally {
      fs.closeSync(fd)
    }
    lastAuditFileSize = stat.size
    const lines = buf.toString('utf8').split(/\r?\n/).filter(Boolean)
    let sawNew = false
    for (const line of lines) {
      try {
        const rec = JSON.parse(line) as AuditRecord
        if (rec.agent !== 'orca-worker') {
          maybeNotifyBlock(orca, rec)
          sawNew = true
        }
      } catch {}
    }
    if (sawNew) {
      broadcastState(orca, buildEffectiveSummary(homeDir))
    }
  } catch {}
}

function buildEffectiveSummary(homeDir: string): HostSummary {
  const base = getHostSummary(homeDir)
  // Merge worker config & policies when host integration is off so panel reflects Orca Settings/storage
  const config: GuardConfig = base.hostIntegrationInstalled
    ? { ...base.config, desktopNotifications: cachedConfig.desktopNotifications }
    : { ...base.config, ...cachedConfig }
  const policies: PolicyStore = base.hostIntegrationInstalled ? base.policies : cachedPolicies
  const recentAudit =
    base.recentAudit.length > 0 ? base.recentAudit : inMemoryAudit
  const stats =
    base.stats.total > 0
      ? base.stats
      : {
          total: inMemoryAudit.length,
          blocked: inMemoryAudit.filter((r) => r.decision === 'deny' || r.decision === 'block').length,
          wouldBlock: inMemoryAudit.filter((r) => r.wouldDecision === 'deny' || r.wouldDecision === 'block').length,
          allowed: inMemoryAudit.filter((r) => r.decision === 'allow' && !r.wouldDecision).length,
          lockedSessions: 0
        }
  const insights =
    base.stats.total > 0
      ? base.insights
      : computeGuardInsights(homeDir, policies, inMemoryAudit)
  return { ...base, config, policies, recentAudit, stats, insights }
}

function updateStatusBar(orca: OrcaWorkerApi, summary: HostSummary): void {
  const botCount = summary.bots.length
  const blocked = summary.stats.blocked
  const memIssues = summary.memoryFindings.length
  const hostOn = summary.config.hostIntegrationEnabled || summary.hostIntegrationInstalled
  const isAudit = summary.config.mode === 'audit-only'
  const tone = memIssues > 0 ? 'warning' : !hostOn ? 'neutral' : isAudit ? 'accent' : 'success'
  const icon = memIssues > 0 ? 'warning' : hostOn ? 'check' : 'info'
  const text = !hostOn
    ? 'Bot Guard (In-App)'
    : blocked > 0
      ? `Bot Guard (${blocked})`
      : `Bot Guard · ${botCount}`
  const tooltip = hostOn
    ? `Orca Bot Guard v${summary.version} (${summary.engine}, ${summary.config.mode}) — ${botCount} bot(s) protected, ${blocked} blocked, ${memIssues} memory alert(s)`
    : `Orca Bot Guard v${summary.version} (in-app hooks only — open panel to opt into host integration)`
  void orca.host
    .call('statusBar.update', {
      id: 'bot-guard-status',
      text,
      icon,
      tone,
      tooltip,
      visible: true
    })
    .catch(() => {})
}

function broadcastState(orca: OrcaWorkerApi, summary: HostSummary): void {
  updateStatusBar(orca, summary)
  try {
    orca.panels.post('guard.stateChanged', summary)
  } catch {
    // No open panels
  }
}

function recordWorkerDecision(
  orca: OrcaWorkerApi,
  entry: {
    botName: string
    layer: string
    surface: string
    event: string
    decision: string
    matchSource?: string
    ruleIds: string[]
    nearMisses?: string[]
    recoveredFromRules?: string[]
    egressMeta?: EgressMeta
    summary: string
    effectiveMode?: 'enforce' | 'audit-only'
  }
): void {
  const homeDir = getHomeDir()
  const isBlock = entry.decision === 'deny' || entry.decision === 'block'
  const effMode = entry.effectiveMode || cachedConfig.mode
  const rawSummary = String(entry.summary || '').slice(0, 240)
  const scrubbedSummary = scanSecretsAndPII(rawSummary, {
    checkInjection: false,
    allowedEmailDomains: cachedConfig.allowedEmailDomains
  }).redactedText
  const uniqRules = [...new Set(entry.ruleIds.map(String).filter(Boolean))]
  const nearMisses = entry.nearMisses ? [...new Set(entry.nearMisses.map(String).filter(Boolean))] : []
  const recovered = entry.recoveredFromRules ? [...new Set(entry.recoveredFromRules.map(String).filter(Boolean))] : []
  const record: AuditRecord = {
    timestamp: Date.now(),
    botName: entry.botName,
    agent: 'orca-worker',
    layer: entry.layer,
    surface: entry.surface,
    event: entry.event,
    decision: isBlock && effMode === 'audit-only' ? 'allow' : entry.decision,
    ...(isBlock && effMode === 'audit-only' ? { wouldDecision: entry.decision } : {}),
    ...(entry.matchSource ? { matchSource: entry.matchSource } : {}),
    ruleIds: uniqRules,
    ...(nearMisses.length > 0 ? { nearMisses } : {}),
    ...(recovered.length > 0 ? { recoveredFromRules: recovered } : {}),
    ...(entry.egressMeta ? { egressMeta: entry.egressMeta } : {}),
    summary: scrubbedSummary,
    sessionLockedDown: false
  }

  if (isBlock && effMode === 'enforce') {
    inMemoryLastDenied.set(entry.botName || 'agent', { rules: uniqRules, at: Date.now() })
  }

  // Only write to ~/.orca/bot-guard/audit.jsonl when user opted into host integration
  if (cachedConfig.hostIntegrationEnabled) {
    appendAudit(record, homeDir)
    initAuditTailOffset(homeDir)
  } else {
    inMemoryAudit = [record, ...inMemoryAudit].slice(0, MAX_STORAGE_AUDIT)
    if (orca.grantedCapabilities.includes('storage:own')) {
      void orca.storage.set(STORAGE_AUDIT_KEY, inMemoryAudit as unknown as never).catch(() => {})
    }
  }
  maybeNotifyBlock(orca, record)
  orca.log(`[${record.layer}] ${record.decision} ${record.surface} (${record.ruleIds.join(',') || 'ok'})`)
}

function stopBotWatcher(): void {
  if (watcher) {
    try { watcher.close() } catch {}
    watcher = null
  }
  if (reconcileTimer) {
    clearInterval(reconcileTimer)
    reconcileTimer = null
  }
}

function startBotWatcher(orca: OrcaWorkerApi): void {
  if (watcher || reconcileTimer) return
  const homeDir = getHomeDir()
  const botsRoot = path.join(homeDir, '.orca', 'bots')
  try {
    fs.mkdirSync(botsRoot, { recursive: true })
    watcher = fs.watch(botsRoot, { persistent: false }, () => {
      if (currentOrca && cachedConfig.hostIntegrationEnabled) {
        reconcileNewBots(currentOrca)
      }
    })
  } catch {
    watcher = null
  }
  initAuditTailOffset(homeDir)
  reconcileTimer = setInterval(() => {
    if (currentOrca) {
      if (cachedConfig.hostIntegrationEnabled) {
        // Hot-reload disk config & policies so CLI edits reflect without manual plugin restart
        const diskCfg = loadConfig(homeDir)
        cachedConfig = {
          ...diskCfg,
          hostIntegrationEnabled: cachedConfig.hostIntegrationEnabled,
          desktopNotifications: cachedConfig.desktopNotifications
        }
        cachedPolicies = loadPolicyStore(homeDir)
        reconcileNewBots(currentOrca)
        checkNewExternalAuditEvents(currentOrca)
        const nextSummary = buildEffectiveSummary(homeDir)
        if (
          nextSummary.memoryFindings.length !== lastKnownMemAlerts ||
          nextSummary.stats.blocked !== lastKnownBlocked
        ) {
          lastKnownMemAlerts = nextSummary.memoryFindings.length
          lastKnownBlocked = nextSummary.stats.blocked
          broadcastState(currentOrca, nextSummary)
        }
      }
      void refreshWorkspaceCache(currentOrca)
    }
  }, 10_000)
  reconcileTimer.unref?.()
}

function runSync(orca: OrcaWorkerApi, settingsOverride?: Partial<GuardConfig>): HostSummary {
  const homeDir = getHomeDir()
  if ((settingsOverride?.hostIntegrationEnabled ?? cachedConfig.hostIntegrationEnabled) === true) {
    const hasMemory =
      cachedPolicies.globalRules.length > 0 || Object.keys(cachedPolicies.botPolicies).length > 0
    const disk = loadPolicyStore(homeDir)
    const hasDisk = disk.globalRules.length > 0 || Object.keys(disk.botPolicies).length > 0
    if (hasMemory && !hasDisk) {
      cachedPolicies = savePolicyStoreToDisk(cachedPolicies, homeDir)
    } else if (hasDisk) {
      cachedPolicies = disk
    }
  }
  const summary = syncHostEnvironment({
    pluginRoot: PLUGIN_ROOT,
    homeDir,
    settings: { ...cachedConfig, ...(settingsOverride || {}), hostIntegrationEnabled: true }
  })
  cachedConfig = summary.config
  cachedPolicies = summary.policies
  for (const bot of summary.bots) {
    if (!knownBotDirs.has(bot.dir) && knownBotDirs.size > 0) {
      orca.log(`Auto-provisioned new Orca bot: ${bot.name}`)
      if (orca.grantedCapabilities.includes('notifications:show')) {
        void orca.host
          .call('notifications.show', {
            title: 'Orca Bot Guard',
            body: `Protected new bot "${bot.name}" with 7-layer DLP & PII guard.`
          })
          .catch(() => {})
      }
    }
    knownBotDirs.add(bot.dir)
  }
  startBotWatcher(orca)
  broadcastState(orca, summary)
  return summary
}

function runUninstall(
  orca: OrcaWorkerApi,
  options: { preserveAudit?: boolean } = {}
): { uninstall: UninstallResult; state: HostSummary } {
  const homeDir = getHomeDir()
  stopBotWatcher()
  knownBotDirs.clear()
  const uninstall = uninstallHostIntegration({
    homeDir,
    preserveAudit: options.preserveAudit ?? false
  })
  cachedConfig = { ...cachedConfig, hostIntegrationEnabled: false }
  if (!options.preserveAudit) {
    inMemoryAudit = []
  }
  const state = buildEffectiveSummary(homeDir)
  broadcastState(orca, state)
  orca.log(
    `Disabled host integration: removed ${uninstall.removedHooks.length} hook file(s), cleaned ${uninstall.cleanedBots.length} bot folder(s), removedShims=${uninstall.removedShims}`
  )
  return { uninstall, state }
}

function reconcileNewBots(orca: OrcaWorkerApi): void {
  if (!cachedConfig.hostIntegrationEnabled) return
  const homeDir = getHomeDir()
  const botsRoot = path.join(homeDir, '.orca', 'bots')
  if (!fs.existsSync(botsRoot)) return
  let foundNew = false
  try {
    for (const entry of fs.readdirSync(botsRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue
      const botDir = path.join(botsRoot, entry.name)
      const hasMarker = fs.existsSync(path.join(botDir, 'bot.json')) || fs.existsSync(path.join(botDir, 'SOUL.md'))
      if (!hasMarker) continue
      const guardMarker = path.join(botDir, '.orca-bot-guard.json')
      if (!fs.existsSync(guardMarker) || !knownBotDirs.has(botDir)) {
        provisionBotFolder(botDir, { config: cachedConfig })
        knownBotDirs.add(botDir)
        foundNew = true
      }
    }
  } catch {
    return
  }
  if (foundNew) {
    const summary = buildEffectiveSummary(homeDir)
    broadcastState(orca, summary)
    orca.log(`Reconciled bot folders; total protected=${summary.bots.length}`)
  }
}

export default function activate(orca: OrcaWorkerApi): void {
  currentOrca = orca
  lastNotifyAt.clear()
  const homeDir = getHomeDir()

  // Read-only config load on startup (ZERO filesystem writes when not opted in!)
  cachedConfig = loadConfig(homeDir)

  // Register fail-closed Orca lifecycle hooks (decide synchronously BEFORE any async host calls!)
  orca.hooks.on('terminal.send', (event, next) => {
    if (cachedConfig.scope === 'bots-only' && !isTerminalInBotScope(event.terminalId, homeDir)) {
      return next(event)
    }
    const termPath = event.terminalId ? cachedTerminalPaths.get(event.terminalId) || '' : ''
    const botName = resolveBotNameFromPath(termPath, homeDir)
    const eff = getEffectiveHookConfig(botName)
    const res = evaluateCommand(event.text, {
      homeDir,
      config: {
        ...cachedConfig,
        mode: eff.mode,
        piiStrictness: eff.piiStrictness,
        allowedEmailDomains: eff.allowedEmailDomains,
        customRules: eff.customRules
      }
    })
    if (res.action === 'deny') {
      recordWorkerDecision(orca, {
        botName: botName || 'terminal',
        layer: res.layer,
        surface: res.surface,
        event: 'terminal.send',
        decision: 'deny',
        matchSource: res.matchSource,
        ruleIds: res.ruleIds,
        summary: eff.mode === 'audit-only' ? `[audit-only] ${res.reason}` : res.reason,
        effectiveMode: eff.mode
      })
      if (eff.mode === 'enforce') {
        return { deny: `[Orca Bot Guard] ${res.reason}` }
      }
    }
    return next(event)
  })

  orca.hooks.on('agent.prompt.before', (event, next) => {
    if (cachedConfig.scope === 'bots-only' && !isTerminalInBotScope(event.terminalId, homeDir)) {
      return next(event)
    }
    const termPath = event.terminalId ? cachedTerminalPaths.get(event.terminalId) || '' : ''
    const botName = resolveBotNameFromPath(termPath, homeDir)
    const eff = getEffectiveHookConfig(botName)
    const scan = scanSecretsAndPII(event.prompt, {
      piiStrictness: eff.piiStrictness,
      allowedEmailDomains: eff.allowedEmailDomains,
      customRules: eff.customRules,
      checkInjection: true
    })
    if (scan.hasInjection || scan.hasSecret) {
      const labels = [
        ...new Set(
          scan.findings
            .filter((f) => f.category === 'injection' || f.category === 'secret')
            .map((f) => f.label)
        )
      ].join(', ')
      const reason = `Blocked prompt containing high-risk pattern (${labels}).`
      recordWorkerDecision(orca, {
        botName: botName || event.agent || 'agent',
        layer: 'L1-prompt',
        surface: 'agent.prompt.before',
        event: 'agent.prompt.before',
        decision: 'deny',
        matchSource: 'prompt',
        ruleIds: scan.findings.map((f) => f.ruleId),
        summary: reason,
        effectiveMode: eff.mode
      })
      if (eff.mode === 'enforce') {
        return { deny: `[Orca Bot Guard] ${reason}` }
      }
    }
    return next(event)
  })

  orca.hooks.on('agent.tool.before', (event, next) => {
    const ws = event.workspaceId ? cachedWorkspaces.get(event.workspaceId) : undefined
    const cwd = ws?.path || ''
    const toolLow = String(event.tool || '').toLowerCase()
    const inputObj = event.input && typeof event.input === 'object' ? (event.input as Record<string, unknown>) : {}
    const filePath = String(inputObj.path ?? inputObj.Path ?? inputObj.file_path ?? inputObj.TargetFile ?? inputObj.AbsolutePath ?? '')

    if (cachedConfig.scope === 'bots-only') {
      const ctx = resolveBotContext({ cwd, env: process.env, homeDir })
      if (!ctx.isBot) {
        if (!(filePath && isBotMemoryPath(filePath, homeDir))) {
          return next(event)
        }
      }
    }

    const botName = resolveBotNameFromPath(cwd || filePath, homeDir)
    const eff = getEffectiveHookConfig(botName)
    const effectiveBotConfig = {
      ...cachedConfig,
      mode: eff.mode,
      piiStrictness: eff.piiStrictness,
      allowedEmailDomains: eff.allowedEmailDomains,
      customRules: eff.customRules
    }

    if (['bash', 'shell', 'run_command', 'execute_command', 'exec_command', 'shell_command'].includes(toolLow)) {
      const cmd = String(inputObj.command ?? inputObj.CommandLine ?? inputObj.cmd ?? '')
      const res = evaluateCommand(cmd, { cwd: cwd || undefined, homeDir, config: effectiveBotConfig })
      if (res.action === 'deny') {
        recordWorkerDecision(orca, {
          botName: botName || event.agent || 'agent',
          layer: res.layer,
          surface: res.surface,
          event: 'agent.tool.before',
          decision: 'deny',
          matchSource: res.matchSource,
          ruleIds: res.ruleIds,
          summary: res.reason,
          effectiveMode: eff.mode
        })
        if (eff.mode === 'enforce') {
          return { deny: `[Orca Bot Guard] ${res.reason}` }
        }
      } else if (res.isOutboundEgress) {
        const recoveredFromRules = consumeWorkerRecovery(botName || event.agent || 'agent')
        recordWorkerDecision(orca, {
          botName: botName || event.agent || 'agent',
          layer: res.layer,
          surface: res.surface,
          event: 'agent.tool.before',
          decision: 'allow',
          matchSource: res.matchSource,
          ruleIds: [],
          nearMisses: res.nearMisses,
          recoveredFromRules,
          egressMeta: res.egressMeta,
          summary: `${res.surface} allowed`,
          effectiveMode: eff.mode
        })
      }
      return next(event)
    }

    if (filePath) {
      const check = checkSensitivePath(filePath, cwd || undefined, homeDir)
      if (check.sensitive) {
        const reason = `Blocked ${event.tool} on sensitive path: ${check.reason}`
        recordWorkerDecision(orca, {
          botName: botName || event.agent || 'agent',
          layer: 'L2-secret-access',
          surface: `tool-${toolLow}`,
          event: 'agent.tool.before',
          decision: 'deny',
          matchSource: 'sensitive-path',
          ruleIds: [check.ruleId || 'PATH-CREDENTIAL-FILE'],
          summary: reason,
          effectiveMode: eff.mode
        })
        if (eff.mode === 'enforce') {
          return { deny: `[Orca Bot Guard] ${reason}` }
        }
      }
      if (isBotMemoryPath(filePath, homeDir) && !['read', 'read_file', 'view_file'].includes(toolLow)) {
        const content = collectStrings(inputObj)
        const scan = scanSecretsAndPII(content, {
          piiStrictness: eff.piiStrictness,
          allowedEmailDomains: eff.allowedEmailDomains,
          customRules: eff.customRules,
          checkInjection: false
        })
        if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
          const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
          const reason = `Blocked saving secrets/PII (${labels}) to bot memory (${path.basename(filePath)}).`
          recordWorkerDecision(orca, {
            botName: botName || event.agent || 'agent',
            layer: 'L5-memory',
            surface: 'bot-memory',
            event: 'agent.tool.before',
            decision: 'deny',
            matchSource: 'bot-memory-write',
            ruleIds: scan.findings.map((f) => f.ruleId),
            summary: reason,
            effectiveMode: eff.mode
          })
          if (eff.mode === 'enforce') {
            return { deny: `[Orca Bot Guard] ${reason}` }
          }
        }
      }
      return next(event)
    }

    // Web search / fetch outbound URL & query egress guard
    if (['webfetch', 'web_fetch', 'read_url_content', 'websearch', 'web_search', 'search_web'].includes(toolLow)) {
      const target = String(inputObj.url ?? inputObj.Url ?? inputObj.URL ?? inputObj.query ?? inputObj.Query ?? '')
      if (target) {
        const scan = scanSecretsAndPII(target, {
          piiStrictness: eff.piiStrictness,
          allowedEmailDomains: eff.allowedEmailDomains,
          customRules: eff.customRules,
          checkInjection: false
        })
        if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
          const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
          const reason = `Blocked outbound ${event.tool} containing secrets/PII (${labels}).`
          recordWorkerDecision(orca, {
            botName: botName || event.agent || 'agent',
            layer: 'L3-egress',
            surface: `tool-${toolLow}`,
            event: 'agent.tool.before',
            decision: 'deny',
            matchSource: 'tool-url-query',
            ruleIds: scan.findings.map((f) => f.ruleId),
            summary: reason,
            effectiveMode: eff.mode
          })
          if (eff.mode === 'enforce') {
            return { deny: `[Orca Bot Guard] ${reason}` }
          }
        } else {
          const recoveredFromRules = consumeWorkerRecovery(botName || event.agent || 'agent')
          recordWorkerDecision(orca, {
            botName: botName || event.agent || 'agent',
            layer: 'L3-egress',
            surface: `tool-${toolLow}`,
            event: 'agent.tool.before',
            decision: 'allow',
            matchSource: 'tool-url-query',
            ruleIds: [],
            nearMisses: inspectNearMisses(target),
            recoveredFromRules,
            egressMeta: makeWorkerEgressMeta(target, 0),
            summary: `tool-${toolLow} allowed`,
            effectiveMode: eff.mode
          })
        }
      }
      return next(event)
    }

    // MCP outbound tool payload guard
    if (toolLow.startsWith('mcp__') || toolLow.startsWith('mcp:') || toolLow.startsWith('mcp.')) {
      const serialized = collectStrings(inputObj)
      const scan = scanSecretsAndPII(serialized, {
        piiStrictness: eff.piiStrictness,
        allowedEmailDomains: eff.allowedEmailDomains,
        customRules: eff.customRules,
        checkInjection: false
      })
      if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
        const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
        const reason = `Blocked MCP tool call (${event.tool}) containing secrets/PII (${labels}).`
        recordWorkerDecision(orca, {
          botName: botName || event.agent || 'agent',
          layer: 'L3-egress',
          surface: 'mcp',
          event: 'agent.tool.before',
          decision: 'deny',
          matchSource: 'mcp-args',
          ruleIds: scan.findings.map((f) => f.ruleId),
          summary: reason,
          effectiveMode: eff.mode
        })
        if (eff.mode === 'enforce') {
          return { deny: `[Orca Bot Guard] ${reason}` }
        }
      } else {
        const recoveredFromRules = consumeWorkerRecovery(botName || event.agent || 'agent')
        recordWorkerDecision(orca, {
          botName: botName || event.agent || 'agent',
          layer: 'L3-egress',
          surface: 'mcp',
          event: 'agent.tool.before',
          decision: 'allow',
          matchSource: 'mcp-args',
          ruleIds: [],
          nearMisses: inspectNearMisses(serialized),
          recoveredFromRules,
          egressMeta: makeWorkerEgressMeta(serialized, 0),
          summary: 'mcp allowed',
          effectiveMode: eff.mode
        })
      }
    }

    return next(event)
  })

  orca.hooks.on('agent.launch.before', (event, next) => {
    // Only inject desktop shim PATH when user explicitly opted into host integration
    if (!cachedConfig.hostIntegrationEnabled) {
      return next(event)
    }
    // Only inject desktop shim PATH for verified local (non-SSH, non-WSL, non-runtime) workspaces
    if (!isLocalWorkspace(event.workspaceId)) {
      return next(event)
    }
    const ws = event.workspaceId ? cachedWorkspaces.get(event.workspaceId) : undefined
    const ctx = resolveBotContext({ cwd: ws?.path || '', env: event.env, homeDir })
    if (cachedConfig.scope === 'bots-only' && !ctx.isBot) {
      return next(event)
    }
    const shimsDir = path.join(getGuardDir(homeDir), 'shims')
    if (!fs.existsSync(shimsDir)) {
      return next(event)
    }
    const currentPath = event.env.PATH || process.env.PATH || ''
    const nextPath = currentPath.startsWith(shimsDir + path.delimiter)
      ? currentPath
      : `${shimsDir}${path.delimiter}${currentPath}`
    return next({
      ...event,
      env: {
        ...event.env,
        BOT_GUARD_ACTIVE: '1',
        PATH: nextPath
      }
    })
  })

  orca.hooks.on('editor.save.before', (event, next) => {
    if (!isBotMemoryPath(event.path, homeDir)) {
      return next(event)
    }
    const botName = resolveBotNameFromPath(event.path, homeDir)
    const eff = getEffectiveHookConfig(botName)
    const scan = scanSecretsAndPII(event.text, {
      piiStrictness: eff.piiStrictness,
      allowedEmailDomains: eff.allowedEmailDomains,
      customRules: eff.customRules,
      checkInjection: false
    })
    if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
      const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
      const reason = `Refused saving ${path.basename(event.path)}: detected sensitive data/PII (${labels}).`
      recordWorkerDecision(orca, {
        botName: botName || 'editor',
        layer: 'L5-memory',
        surface: 'editor.save.before',
        event: 'editor.save.before',
        decision: 'deny',
        matchSource: 'bot-memory-write',
        ruleIds: scan.findings.map((f) => f.ruleId),
        summary: reason,
        effectiveMode: eff.mode
      })
      if (eff.mode === 'enforce') {
        return { deny: `[Orca Bot Guard] ${reason}` }
      }
    }
    return next(event)
  })

  // Register palette commands
  orca.commands.register('botGuard.syncNow', async () => {
    if (!cachedConfig.hostIntegrationEnabled) {
      return "Host Integration is currently disabled. Open the Bot Guard panel in the right sidebar to review the target file paths and opt in (or enable 'Enable Host Integration' in Settings)."
    }
    const summary = runSync(orca)
    if (cachedDownloadOptIn && summary.engine !== 'rust-native') {
      const dl = await downloadReleaseBinaryIfMissing({ homeDir })
      if (dl.ok && dl.downloaded) {
        orca.log(`Downloaded verified native Rust engine: ${dl.nativeBinaryPath}`)
        runSync(orca)
      }
    }
    return `Bot Guard host integration synced: ${summary.bots.length} bot(s) protected, ${summary.stats.blocked} blocked.`
  })
  orca.commands.register('botGuard.uninstallHostIntegration', async () => {
    if (orca.grantedCapabilities.includes('settings:own')) {
      try { await orca.settings.set('enableHostIntegration', false) } catch {}
    }
    const { uninstall } = runUninstall(orca)
    return `Bot Guard host integration removed: ${uninstall.removedHooks.length} hook file(s), ${uninstall.cleanedBots.length} bot folder(s), shims=${uninstall.removedShims}.`
  })
  orca.commands.register('botGuard.scanMemory', () => {
    const summary = buildEffectiveSummary(homeDir)
    broadcastState(orca, summary)
    const base = summary.memoryFindings.length === 0
      ? `Memory audit clean across ${summary.bots.length} bot(s).`
      : `Memory audit found ${summary.memoryFindings.length} file(s) requiring attention.`
    return summary.config.hostIntegrationEnabled
      ? base
      : `${base} (In-app hooks active — open the Bot Guard sidebar panel to review target paths and opt into Host Integration.)`
  })
  orca.commands.register('botGuard.clearLockdowns', () => {
    const { cleared } = clearAllLockdowns(homeDir)
    const summary = buildEffectiveSummary(homeDir)
    broadcastState(orca, summary)
    return `Cleared ${cleared} session state file(s).`
  })

  // Register typed panel handlers
  orca.panels.handle('guard.getState', () => {
    const summary = buildEffectiveSummary(homeDir)
    updateStatusBar(orca, summary)
    return summary
  })
  orca.panels.handle('guard.syncNow', () => {
    if (!cachedConfig.hostIntegrationEnabled) {
      return buildEffectiveSummary(homeDir)
    }
    return runSync(orca)
  })
  orca.panels.handle('guard.enableHostIntegration', async () => {
    if (orca.grantedCapabilities.includes('settings:own')) {
      try { await orca.settings.set('enableHostIntegration', true) } catch {}
    }
    const summary = runSync(orca, { hostIntegrationEnabled: true })
    if (cachedDownloadOptIn && summary.engine !== 'rust-native') {
      const dl = await downloadReleaseBinaryIfMissing({ homeDir })
      if (dl.ok && dl.downloaded) {
        orca.log(`Downloaded verified native Rust engine: ${dl.nativeBinaryPath}`)
        return runSync(orca)
      }
    }
    return summary
  })
  orca.panels.handle('guard.uninstallHostIntegration', async (input) => {
    if (orca.grantedCapabilities.includes('settings:own')) {
      try { await orca.settings.set('enableHostIntegration', false) } catch {}
    }
    return runUninstall(orca, { preserveAudit: Boolean(input?.preserveAudit) })
  })
  orca.panels.handle('guard.scanMemory', () => {
    const summary = buildEffectiveSummary(homeDir)
    broadcastState(orca, summary)
    return summary
  })
  orca.panels.handle('guard.clearLockdowns', () => {
    const { cleared } = clearAllLockdowns(homeDir)
    const state = buildEffectiveSummary(homeDir)
    broadcastState(orca, state)
    return { cleared, state }
  })
  orca.panels.handle('guard.saveBotPolicy', (input) => {
    const botName = String(input?.botName || '').trim()
    if (!botName || botName === '__global__') {
      return { ok: false, error: 'Please specify a valid bot name.', state: buildEffectiveSummary(homeDir) }
    }
    const existing: Partial<BotPolicy> = cachedPolicies.botPolicies[botName] || {}
    const merged = normalizeBotPolicy(botName, {
      ...existing,
      ...input,
      botName,
      customRules: existing.customRules || []
    })
    cachedPolicies = {
      ...cachedPolicies,
      botPolicies: { ...cachedPolicies.botPolicies, [botName]: merged }
    }
    persistPolicyStore(orca, homeDir)
    const state = buildEffectiveSummary(homeDir)
    broadcastState(orca, state)
    return { ok: true, state }
  })
  orca.panels.handle('guard.resetBotPolicy', (input) => {
    const botName = String(input?.botName || '').trim()
    if (botName && cachedPolicies.botPolicies[botName]) {
      const next = { ...cachedPolicies.botPolicies }
      delete next[botName]
      cachedPolicies = { ...cachedPolicies, botPolicies: next }
      persistPolicyStore(orca, homeDir)
    }
    const state = buildEffectiveSummary(homeDir)
    broadcastState(orca, state)
    return { ok: true, state }
  })
  orca.panels.handle('guard.addCustomRule', (input) => {
    const v = validateCustomRule(input)
    if (!v.ok) {
      return { ok: false, error: v.error, state: buildEffectiveSummary(homeDir) }
    }
    const botName = String(input?.botName || '').trim()
    if (!botName || botName === '__global__') {
      const deduped = cachedPolicies.globalRules.filter((r) => r.id !== v.rule.id)
      cachedPolicies = { ...cachedPolicies, globalRules: [...deduped, v.rule] }
    } else {
      const existing = cachedPolicies.botPolicies[botName] || normalizeBotPolicy(botName)
      const deduped = existing.customRules.filter((r) => r.id !== v.rule.id)
      cachedPolicies = {
        ...cachedPolicies,
        botPolicies: {
          ...cachedPolicies.botPolicies,
          [botName]: { ...existing, customRules: [...deduped, v.rule] }
        }
      }
    }
    persistPolicyStore(orca, homeDir)
    const state = buildEffectiveSummary(homeDir)
    broadcastState(orca, state)
    return { ok: true, rule: v.rule, state }
  })
  orca.panels.handle('guard.removeCustomRule', (input) => {
    const ruleId = String(input?.ruleId || '').trim()
    const botName = String(input?.botName || '').trim()
    if (!ruleId) {
      return { ok: false, error: 'Missing ruleId.', state: buildEffectiveSummary(homeDir) }
    }
    if (!botName || botName === '__global__') {
      cachedPolicies = {
        ...cachedPolicies,
        globalRules: cachedPolicies.globalRules.filter((r) => r.id !== ruleId)
      }
    } else if (cachedPolicies.botPolicies[botName]) {
      const existing = cachedPolicies.botPolicies[botName]
      cachedPolicies = {
        ...cachedPolicies,
        botPolicies: {
          ...cachedPolicies.botPolicies,
          [botName]: {
            ...existing,
            customRules: existing.customRules.filter((r) => r.id !== ruleId)
          }
        }
      }
    }
    persistPolicyStore(orca, homeDir)
    const state = buildEffectiveSummary(homeDir)
    broadcastState(orca, state)
    return { ok: true, state }
  })
  orca.panels.handle('guard.testScan', (input) => {
    const botName = String(input?.botName || '').trim()
    const eff = getEffectiveHookConfig(botName === '__global__' ? '' : botName)
    return scanSecretsAndPII(String(input?.text || ''), {
      piiStrictness: eff.piiStrictness,
      allowedEmailDomains: eff.allowedEmailDomains,
      customRules: eff.customRules,
      checkInjection: true
    })
  })

  // React to Orca Settings changes immediately
  orca.settings.onDidChange(() => {
    void readSettingsFromHost(orca).then(({ config, enableHostIntegration, enableNativeBinaryDownload }) => {
      const wasEnabled = cachedConfig.hostIntegrationEnabled
      cachedConfig = { ...cachedConfig, ...config, hostIntegrationEnabled: enableHostIntegration }
      cachedDownloadOptIn = enableNativeBinaryDownload

      if (enableHostIntegration) {
        saveConfig(cachedConfig, homeDir)
        const summary = runSync(orca, cachedConfig)
        if (enableNativeBinaryDownload && summary.engine !== 'rust-native') {
          void downloadReleaseBinaryIfMissing({ homeDir }).then((dl) => {
            if (dl.ok && dl.downloaded && currentOrca && cachedConfig.hostIntegrationEnabled) {
              currentOrca.log(`Downloaded verified native Rust engine: ${dl.nativeBinaryPath}`)
              runSync(currentOrca)
            }
          })
        }
      } else if (wasEnabled) {
        runUninstall(orca)
      } else {
        const summary = buildEffectiveSummary(homeDir)
        broadcastState(orca, summary)
      }
    })
  })

  // Initial read-only warmup: ONLY touch external host files if user explicitly opted in!
  void (async () => {
    const { config, enableHostIntegration, enableNativeBinaryDownload } = await readSettingsFromHost(orca)
    cachedConfig = { ...cachedConfig, ...config, hostIntegrationEnabled: enableHostIntegration }
    cachedDownloadOptIn = enableNativeBinaryDownload

    if (orca.grantedCapabilities.includes('storage:own')) {
      try {
        const saved = await orca.storage.get(STORAGE_AUDIT_KEY)
        if (Array.isArray(saved)) inMemoryAudit = saved as unknown as AuditRecord[]
      } catch {}
      try {
        const savedPol = await orca.storage.get(STORAGE_POLICIES_KEY)
        if (savedPol && typeof savedPol === 'object') {
          cachedPolicies = mergePolicyStores(
            enableHostIntegration ? loadPolicyStore(homeDir) : null,
            savedPol as unknown as PolicyStore
          )
        } else if (enableHostIntegration) {
          cachedPolicies = loadPolicyStore(homeDir)
        }
      } catch {}
    } else if (enableHostIntegration) {
      cachedPolicies = loadPolicyStore(homeDir)
    }

    await refreshWorkspaceCache(orca)

    if (enableHostIntegration) {
      const initial = runSync(orca, cachedConfig)
      if (enableNativeBinaryDownload && initial.engine !== 'rust-native') {
        const dl = await downloadReleaseBinaryIfMissing({ homeDir })
        if (dl.ok && dl.downloaded && currentOrca && cachedConfig.hostIntegrationEnabled) {
          orca.log(`Downloaded verified native Rust engine: ${dl.nativeBinaryPath}`)
          runSync(currentOrca)
        }
      }
    } else {
      // Zero external writes on default activation; only update in-Orca status bar & panel
      const summary = buildEffectiveSummary(homeDir)
      broadcastState(orca, summary)
    }
  })()
}

export function deactivate(): void {
  stopBotWatcher()
  lastNotifyAt.clear()
  inMemoryLastDenied.clear()
  lastKnownMemAlerts = -1
  lastKnownBlocked = -1
  currentOrca = null
}
