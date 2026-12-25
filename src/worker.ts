import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { OrcaWorkerApi } from 'orca/worker'
import './protocol.ts'
import { evaluateCommand } from './core/command-guard.mjs'
import { checkSensitivePath, isBotMemoryPath, scanSecretsAndPII } from './core/detector.mjs'
import {
  downloadReleaseBinaryIfMissing,
  getHostSummary,
  provisionBotFolder,
  resolveBotContext,
  syncHostEnvironment,
  type HostSummary
} from './core/provisioner.mjs'
import {
  appendAudit,
  clearAllLockdowns,
  getGuardDir,
  getHomeDir,
  loadConfig,
  saveConfig,
  type GuardConfig
} from './core/state-audit.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_ROOT = path.resolve(__dirname, '..')

interface WorkspaceRow {
  id: string
  hostId: string | null
  path: string
}

let watcher: fs.FSWatcher | null = null
let reconcileTimer: ReturnType<typeof setInterval> | null = null
let knownBotDirs = new Set<string>()
let cachedWorkspaces = new Map<string, WorkspaceRow>()
let cachedConfig: GuardConfig = loadConfig()
let currentOrca: OrcaWorkerApi | null = null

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

function readSettingsFromHost(orca: OrcaWorkerApi): Promise<Partial<GuardConfig>> {
  return orca.settings
    .get()
    .then((all) => {
      const next: Partial<GuardConfig> = {}
      if (all.mode === 'enforce' || all.mode === 'audit-only') next.mode = all.mode
      if (all.scope === 'bots-only' || all.scope === 'all-workspaces') next.scope = all.scope
      if (all.piiStrictness === 'strict' || all.piiStrictness === 'standard') {
        next.piiStrictness = all.piiStrictness
      }
      if (typeof all.allowedEmailDomains === 'string') {
        next.allowedEmailDomains = all.allowedEmailDomains
      }
      if (typeof all.autoLockdownThreshold === 'number' && Number.isFinite(all.autoLockdownThreshold)) {
        next.autoLockdownThreshold = Math.max(1, Math.min(10, Math.round(all.autoLockdownThreshold)))
      }
      return next
    })
    .catch(() => ({}))
}

async function refreshWorkspaceCache(orca: OrcaWorkerApi): Promise<void> {
  if (!orca.grantedCapabilities.includes('workspace:read')) return
  try {
    const res = await orca.host.call('workspace.list', {})
    const map = new Map<string, WorkspaceRow>()
    for (const w of res.workspaces || []) {
      map.set(w.id, { id: w.id, hostId: w.hostId ?? null, path: w.path || '' })
    }
    cachedWorkspaces = map
  } catch {
    // Keep previous cache
  }
}

function updateStatusBar(orca: OrcaWorkerApi, summary: HostSummary): void {
  const botCount = summary.bots.length
  const blocked = summary.stats.blocked
  const memIssues = summary.memoryFindings.length
  const isAudit = summary.config.mode === 'audit-only'
  const tone = memIssues > 0 ? 'warning' : isAudit ? 'accent' : 'success'
  const icon = memIssues > 0 ? 'warning' : 'check'
  const text = blocked > 0 ? `Bot Guard (${blocked})` : `Bot Guard · ${botCount}`
  const tooltip = `Orca Bot Guard v${summary.version} (${summary.engine}, ${summary.config.mode}) — ${botCount} bot(s) protected, ${blocked} blocked, ${memIssues} memory alert(s)`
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
    ruleIds: string[]
    summary: string
  }
): void {
  const homeDir = getHomeDir()
  const isBlock = entry.decision === 'deny' || entry.decision === 'block'
  const record = appendAudit(
    {
      botName: entry.botName,
      agent: 'orca-worker',
      layer: entry.layer,
      surface: entry.surface,
      event: entry.event,
      decision: isBlock && cachedConfig.mode === 'audit-only' ? 'allow' : entry.decision,
      wouldDecision: isBlock && cachedConfig.mode === 'audit-only' ? entry.decision : undefined,
      ruleIds: entry.ruleIds,
      summary: entry.summary,
      sessionLockedDown: false
    },
    homeDir
  )
  orca.log(`[${record.layer}] ${record.decision} ${record.surface} (${record.ruleIds.join(',') || 'ok'})`)
}

function runSync(orca: OrcaWorkerApi, settingsOverride?: Partial<GuardConfig>): HostSummary {
  const homeDir = getHomeDir()
  const summary = syncHostEnvironment({
    pluginRoot: PLUGIN_ROOT,
    homeDir,
    settings: settingsOverride
  })
  cachedConfig = summary.config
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
  broadcastState(orca, summary)
  return summary
}

function reconcileNewBots(orca: OrcaWorkerApi): void {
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
    const summary = getHostSummary(homeDir)
    broadcastState(orca, summary)
    orca.log(`Reconciled bot folders; total protected=${summary.bots.length}`)
  }
}

export default function activate(orca: OrcaWorkerApi): void {
  currentOrca = orca
  const homeDir = getHomeDir()

  // Initial synchronous config load so hooks are immediately ready
  cachedConfig = loadConfig(homeDir)

  // Register fail-closed Orca lifecycle hooks (decide synchronously BEFORE any async host calls!)
  orca.hooks.on('terminal.send', (event, next) => {
    const res = evaluateCommand(event.text, { homeDir, config: cachedConfig })
    if (res.action === 'deny') {
      if (cachedConfig.mode === 'enforce') {
        recordWorkerDecision(orca, {
          botName: 'terminal',
          layer: res.layer,
          surface: res.surface,
          event: 'terminal.send',
          decision: 'deny',
          ruleIds: res.ruleIds,
          summary: res.reason
        })
        return { deny: `[Orca Bot Guard] ${res.reason}` }
      }
      recordWorkerDecision(orca, {
        botName: 'terminal',
        layer: res.layer,
        surface: res.surface,
        event: 'terminal.send',
        decision: 'deny',
        ruleIds: res.ruleIds,
        summary: `[audit-only] ${res.reason}`
      })
    }
    return next(event)
  })

  orca.hooks.on('agent.prompt.before', (event, next) => {
    const scan = scanSecretsAndPII(event.prompt, {
      piiStrictness: cachedConfig.piiStrictness,
      allowedEmailDomains: cachedConfig.allowedEmailDomains,
      checkInjection: true
    })
    if (scan.hasInjection || scan.hasSecret) {
      const labels = [...new Set(scan.findings.filter((f) => f.category === 'injection' || f.category === 'secret').map((f) => f.label))].join(', ')
      const reason = `Blocked prompt containing high-risk pattern (${labels}).`
      recordWorkerDecision(orca, {
        botName: event.agent || 'agent',
        layer: 'L1-prompt',
        surface: 'agent.prompt.before',
        event: 'agent.prompt.before',
        decision: 'deny',
        ruleIds: scan.findings.map((f) => f.ruleId),
        summary: reason
      })
      if (cachedConfig.mode === 'enforce') {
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

    // If scope is bots-only, check bot context using cached workspace path
    if (cachedConfig.scope === 'bots-only') {
      const ctx = resolveBotContext({ cwd, env: process.env, homeDir })
      if (!ctx.isBot) {
        // Still always protect bot memory writes even from outside workspaces
        const maybePath = String(inputObj.path ?? inputObj.Path ?? inputObj.file_path ?? '')
        if (!(maybePath && isBotMemoryPath(maybePath, homeDir))) {
          return next(event)
        }
      }
    }

    if (['bash', 'shell', 'run_command', 'execute_command', 'exec_command', 'shell_command'].includes(toolLow)) {
      const cmd = String(inputObj.command ?? inputObj.CommandLine ?? inputObj.cmd ?? '')
      const res = evaluateCommand(cmd, { cwd: cwd || undefined, homeDir, config: cachedConfig })
      if (res.action === 'deny') {
        recordWorkerDecision(orca, {
          botName: event.agent || 'agent',
          layer: res.layer,
          surface: res.surface,
          event: 'agent.tool.before',
          decision: 'deny',
          ruleIds: res.ruleIds,
          summary: res.reason
        })
        if (cachedConfig.mode === 'enforce') {
          return { deny: `[Orca Bot Guard] ${res.reason}` }
        }
      }
      return next(event)
    }

    const filePath = String(inputObj.path ?? inputObj.Path ?? inputObj.file_path ?? inputObj.TargetFile ?? inputObj.AbsolutePath ?? '')
    if (filePath) {
      const check = checkSensitivePath(filePath, cwd || undefined, homeDir)
      if (check.sensitive) {
        const reason = `Blocked ${event.tool} on sensitive path: ${check.reason}`
        recordWorkerDecision(orca, {
          botName: event.agent || 'agent',
          layer: 'L2-secret-access',
          surface: `tool-${toolLow}`,
          event: 'agent.tool.before',
          decision: 'deny',
          ruleIds: [check.ruleId || 'PATH-CREDENTIAL-FILE'],
          summary: reason
        })
        if (cachedConfig.mode === 'enforce') {
          return { deny: `[Orca Bot Guard] ${reason}` }
        }
      }
      if (isBotMemoryPath(filePath, homeDir) && !['read', 'read_file', 'view_file'].includes(toolLow)) {
        const content = collectStrings(inputObj)
        const scan = scanSecretsAndPII(content, {
          piiStrictness: cachedConfig.piiStrictness,
          allowedEmailDomains: cachedConfig.allowedEmailDomains,
          checkInjection: false
        })
        if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
          const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
          const reason = `Blocked writing secrets/PII (${labels}) to bot memory (${path.basename(filePath)}).`
          recordWorkerDecision(orca, {
            botName: event.agent || 'agent',
            layer: 'L5-memory',
            surface: 'bot-memory',
            event: 'agent.tool.before',
            decision: 'deny',
            ruleIds: scan.findings.map((f) => f.ruleId),
            summary: reason
          })
          if (cachedConfig.mode === 'enforce') {
            return { deny: `[Orca Bot Guard] ${reason}` }
          }
        }
      }
    }

    return next(event)
  })

  orca.hooks.on('agent.launch.before', (event, next) => {
    // Only inject desktop shim PATH for verified local (non-SSH, non-WSL, non-runtime) workspaces
    if (!isLocalWorkspace(event.workspaceId)) {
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
        ORCA_BOT_GUARD: '1',
        PATH: nextPath
      }
    })
  })

  orca.hooks.on('editor.save.before', (event, next) => {
    if (!isBotMemoryPath(event.path, homeDir)) {
      return next(event)
    }
    const scan = scanSecretsAndPII(event.text, {
      piiStrictness: cachedConfig.piiStrictness,
      allowedEmailDomains: cachedConfig.allowedEmailDomains,
      checkInjection: false
    })
    if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
      const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
      const reason = `Refused saving ${path.basename(event.path)}: detected sensitive data/PII (${labels}).`
      recordWorkerDecision(orca, {
        botName: 'editor',
        layer: 'L5-memory',
        surface: 'editor.save.before',
        event: 'editor.save.before',
        decision: 'deny',
        ruleIds: scan.findings.map((f) => f.ruleId),
        summary: reason
      })
      if (cachedConfig.mode === 'enforce') {
        return { deny: `[Orca Bot Guard] ${reason}` }
      }
    }
    return next(event)
  })

  // Register palette commands
  orca.commands.register('botGuard.syncNow', () => {
    const summary = runSync(orca)
    return `Bot Guard synced: ${summary.bots.length} bot(s) protected, ${summary.stats.blocked} blocked.`
  })
  orca.commands.register('botGuard.scanMemory', () => {
    const summary = getHostSummary(homeDir)
    broadcastState(orca, summary)
    return summary.memoryFindings.length === 0
      ? `Memory audit clean across ${summary.bots.length} bot(s).`
      : `Memory audit found ${summary.memoryFindings.length} file(s) requiring attention.`
  })
  orca.commands.register('botGuard.clearLockdowns', () => {
    const { cleared } = clearAllLockdowns(homeDir)
    const summary = getHostSummary(homeDir)
    broadcastState(orca, summary)
    return `Cleared ${cleared} session state file(s).`
  })

  // Register typed panel handlers
  orca.panels.handle('guard.getState', () => {
    const summary = getHostSummary(homeDir)
    updateStatusBar(orca, summary)
    return summary
  })
  orca.panels.handle('guard.syncNow', () => runSync(orca))
  orca.panels.handle('guard.scanMemory', () => {
    const summary = getHostSummary(homeDir)
    broadcastState(orca, summary)
    return summary
  })
  orca.panels.handle('guard.clearLockdowns', () => {
    const { cleared } = clearAllLockdowns(homeDir)
    const state = getHostSummary(homeDir)
    broadcastState(orca, state)
    return { cleared, state }
  })
  orca.panels.handle('guard.testScan', (input) => {
    return scanSecretsAndPII(String(input?.text || ''), {
      piiStrictness: cachedConfig.piiStrictness,
      allowedEmailDomains: cachedConfig.allowedEmailDomains,
      checkInjection: true
    })
  })

  // React to Orca Settings changes immediately
  orca.settings.onDidChange(() => {
    void readSettingsFromHost(orca).then((s) => {
      cachedConfig = saveConfig(s, homeDir)
      const summary = getHostSummary(homeDir)
      broadcastState(orca, summary)
    })
  })

  // Initial sync & workspace cache warmup (+ async SHA-256 verified native binary fetch when absent)
  void (async () => {
    const settings = await readSettingsFromHost(orca)
    await refreshWorkspaceCache(orca)
    const initial = Object.keys(settings).length > 0 ? runSync(orca, settings) : runSync(orca)
    if (initial.engine !== 'rust-native') {
      const dl = await downloadReleaseBinaryIfMissing({ homeDir })
      if (dl.ok && dl.downloaded) {
        orca.log(`Downloaded verified native Rust engine: ${dl.nativeBinaryPath}`)
        runSync(orca)
      }
    }
  })()

  // Watch ~/.orca/bots for newly created bots + 10s reconciliation
  const botsRoot = path.join(homeDir, '.orca', 'bots')
  try {
    fs.mkdirSync(botsRoot, { recursive: true })
    watcher = fs.watch(botsRoot, { persistent: false }, () => {
      if (currentOrca) reconcileNewBots(currentOrca)
    })
  } catch {
    watcher = null
  }
  reconcileTimer = setInterval(() => {
    if (currentOrca) {
      reconcileNewBots(currentOrca)
      void refreshWorkspaceCache(currentOrca)
    }
  }, 10_000)
  reconcileTimer.unref?.()
}

export function deactivate(): void {
  if (watcher) {
    try { watcher.close() } catch {}
    watcher = null
  }
  if (reconcileTimer) {
    clearInterval(reconcileTimer)
    reconcileTimer = null
  }
  currentOrca = null
}
