import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { scanSecretsAndPII } from './detector.mjs'

export const DEFAULT_CONFIG = {
  hostIntegrationEnabled: false,
  mode: 'enforce',
  scope: 'bots-only',
  piiStrictness: 'strict',
  allowedEmailDomains: 'example.com,example.org,users.noreply.github.com',
  autoLockdownThreshold: 2,
  desktopNotifications: 'important-only'
}

export function getHomeDir(overrideHome) {
  return overrideHome || process.env.ORCA_BOT_GUARD_HOME || os.homedir()
}

export function getGuardDir(homeDir) {
  return path.join(getHomeDir(homeDir), '.orca', 'bot-guard')
}

export function getConfigPath(homeDir) {
  return path.join(getGuardDir(homeDir), 'config.json')
}

export function getAuditPath(homeDir) {
  return path.join(getGuardDir(homeDir), 'audit.jsonl')
}

export function getStateDir(homeDir) {
  return path.join(getGuardDir(homeDir), 'state')
}

export function ensureGuardDirs(homeDir) {
  const dir = getGuardDir(homeDir)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  fs.mkdirSync(getStateDir(homeDir), { recursive: true, mode: 0o700 })
  return dir
}

export function loadConfig(homeDir) {
  try {
    const raw = fs.readFileSync(getConfigPath(homeDir), 'utf8')
    const parsed = JSON.parse(raw)
    return {
      ...DEFAULT_CONFIG,
      ...parsed,
      hostIntegrationEnabled: Boolean(parsed.hostIntegrationEnabled),
      mode: parsed.mode === 'audit-only' ? 'audit-only' : 'enforce',
      scope: parsed.scope === 'all-workspaces' ? 'all-workspaces' : 'bots-only',
      piiStrictness: parsed.piiStrictness === 'standard' ? 'standard' : 'strict',
      autoLockdownThreshold: Math.max(1, Math.min(10, Number(parsed.autoLockdownThreshold) || 2)),
      desktopNotifications:
        parsed.desktopNotifications === 'all-blocks' || parsed.desktopNotifications === 'off'
          ? parsed.desktopNotifications
          : 'important-only'
    }
  } catch {
    return { ...DEFAULT_CONFIG }
  }
}

export function saveConfig(partial, homeDir) {
  ensureGuardDirs(homeDir)
  const merged = { ...loadConfig(homeDir), ...partial }
  fs.writeFileSync(getConfigPath(homeDir), JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 })
  return merged
}

function sessionFilePath(sessionId, homeDir) {
  const hash = crypto.createHash('sha256').update(String(sessionId || 'global')).digest('hex').slice(0, 24)
  return path.join(getStateDir(homeDir), `${hash}.json`)
}

export function loadSessionState(sessionId, homeDir) {
  const filePath = sessionFilePath(sessionId, homeDir)
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'))
    return {
      denyCount: Number(parsed.denyCount) || 0,
      lockedDown: Boolean(parsed.lockedDown),
      stopRetryCount: Number(parsed.stopRetryCount) || 0,
      recentEvents: parsed.recentEvents && typeof parsed.recentEvents === 'object' ? parsed.recentEvents : {},
      updatedAt: Number(parsed.updatedAt) || 0
    }
  } catch {
    return { denyCount: 0, lockedDown: false, stopRetryCount: 0, recentEvents: {}, updatedAt: 0 }
  }
}

export function saveSessionState(sessionId, state, homeDir) {
  ensureGuardDirs(homeDir)
  const now = Date.now()
  const pruned = {}
  for (const [k, ts] of Object.entries(state.recentEvents || {})) {
    if (now - Number(ts) < 60_000) pruned[k] = ts
  }
  const next = { ...state, recentEvents: pruned, updatedAt: now }
  fs.writeFileSync(sessionFilePath(sessionId, homeDir), JSON.stringify(next), { mode: 0o600 })
  return next
}

export function clearAllLockdowns(homeDir) {
  const stateDir = getStateDir(homeDir)
  let cleared = 0
  try {
    for (const name of fs.readdirSync(stateDir)) {
      if (!name.endsWith('.json')) continue
      try {
        fs.unlinkSync(path.join(stateDir, name))
        cleared++
      } catch {}
    }
  } catch {}
  return { cleared }
}

export function appendAudit(entry, homeDir) {
  ensureGuardDirs(homeDir)
  const auditPath = getAuditPath(homeDir)
  // Scrub summary text to guarantee zero raw secret/PII leakage into audit.jsonl
  const rawSummary = String(entry.summary || '').slice(0, 240)
  const scrubbedSummary = scanSecretsAndPII(rawSummary, { checkInjection: false }).redactedText
  const record = {
    timestamp: Date.now(),
    botName: String(entry.botName || 'unknown'),
    agent: String(entry.agent || 'unknown'),
    layer: String(entry.layer || 'unknown'),
    surface: String(entry.surface || 'unknown'),
    event: String(entry.event || 'unknown'),
    decision: String(entry.decision || 'allow'),
    wouldDecision: entry.wouldDecision ? String(entry.wouldDecision) : undefined,
    ruleIds: Array.isArray(entry.ruleIds) ? [...new Set(entry.ruleIds.map(String))] : [],
    summary: scrubbedSummary,
    sessionLockedDown: Boolean(entry.sessionLockedDown)
  }
  fs.appendFileSync(auditPath, JSON.stringify(record) + '\n', { mode: 0o600 })
  return record
}

export function readRecentAudit(limit = 50, homeDir) {
  const auditPath = getAuditPath(homeDir)
  try {
    const text = fs.readFileSync(auditPath, 'utf8')
    const lines = text.split(/\r?\n/).filter(Boolean)
    const items = []
    for (let i = lines.length - 1; i >= 0 && items.length < limit; i--) {
      try {
        items.push(JSON.parse(lines[i]))
      } catch {}
    }
    return items
  } catch {
    return []
  }
}

export function getAuditStats(homeDir) {
  const auditPath = getAuditPath(homeDir)
  let total = 0
  let blocked = 0
  let wouldBlock = 0
  let allowed = 0
  try {
    const lines = fs.readFileSync(auditPath, 'utf8').split(/\r?\n/).filter(Boolean)
    for (const line of lines) {
      total++
      try {
        const rec = JSON.parse(line)
        if (rec.decision === 'deny' || rec.decision === 'block') blocked++
        else if (rec.wouldDecision === 'deny' || rec.wouldDecision === 'block') wouldBlock++
        else allowed++
      } catch {}
    }
  } catch {}
  let lockedSessions = 0
  try {
    for (const name of fs.readdirSync(getStateDir(homeDir))) {
      if (!name.endsWith('.json')) continue
      try {
        const st = JSON.parse(fs.readFileSync(path.join(getStateDir(homeDir), name), 'utf8'))
        if (st.lockedDown) lockedSessions++
      } catch {}
    }
  } catch {}
  return { total, blocked, wouldBlock, allowed, lockedSessions }
}

export function verifyAuditFile(homeDir, customPath) {
  const auditPath = customPath || getAuditPath(homeDir)
  if (!fs.existsSync(auditPath)) {
    return { ok: true, path: auditPath, lines: 0, invalidLines: 0, leaks: [] }
  }
  const lines = fs.readFileSync(auditPath, 'utf8').split(/\r?\n/).filter(Boolean)
  let invalidLines = 0
  const leaks = []
  for (let idx = 0; idx < lines.length; idx++) {
    try {
      JSON.parse(lines[idx])
    } catch {
      invalidLines++
    }
    const scan = scanSecretsAndPII(lines[idx], { checkInjection: false })
    if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
      leaks.push({
        line: idx + 1,
        ruleIds: scan.findings.map((f) => f.ruleId)
      })
    }
  }
  return {
    ok: invalidLines === 0 && leaks.length === 0,
    path: auditPath,
    lines: lines.length,
    invalidLines,
    leaks
  }
}
