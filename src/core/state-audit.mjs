import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { scanSecretsAndPII } from './detector.mjs'
import { loadPolicyStore, validateCustomRule } from './policy.mjs'

const LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4))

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
      lastDeniedRules: Array.isArray(parsed.lastDeniedRules) ? parsed.lastDeniedRules.map(String) : [],
      lastDeniedSurface: typeof parsed.lastDeniedSurface === 'string' ? parsed.lastDeniedSurface : '',
      lastDeniedAt: Number(parsed.lastDeniedAt) || 0,
      updatedAt: Number(parsed.updatedAt) || 0
    }
  } catch {
    return {
      denyCount: 0,
      lockedDown: false,
      stopRetryCount: 0,
      recentEvents: {},
      lastDeniedRules: [],
      lastDeniedSurface: '',
      lastDeniedAt: 0,
      updatedAt: 0
    }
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
  const targetPath = sessionFilePath(sessionId, homeDir)
  const tmpPath = `${targetPath}.tmp-${process.pid}-${now}-${Math.random().toString(36).slice(2, 8)}`
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(next), { mode: 0o600 })
    fs.renameSync(tmpPath, targetPath)
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath)
    } catch {}
    throw err
  }
  return next
}

export function updateSessionState(sessionId, mutator, homeDir) {
  ensureGuardDirs(homeDir)
  const lockPath = `${sessionFilePath(sessionId, homeDir)}.lock`
  let locked = false
  for (let attempt = 0; attempt < 120; attempt++) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600)
      fs.closeSync(fd)
      locked = true
      break
    } catch (err) {
      if (err && err.code === 'EEXIST') {
        try {
          const stat = fs.statSync(lockPath)
          if (Date.now() - stat.mtimeMs > 2000) {
            fs.unlinkSync(lockPath)
            continue
          }
        } catch {
          continue
        }
        Atomics.wait(LOCK_SLEEP_BUF, 0, 0, 2)
        continue
      }
      break
    }
  }

  try {
    const current = loadSessionState(sessionId, homeDir)
    const outcome = mutator(current)
    if (outcome && typeof outcome === 'object' && ('save' in outcome || 'value' in outcome)) {
      const state = outcome.save === false ? current : saveSessionState(sessionId, current, homeDir)
      return { state, value: outcome.value }
    }
    const state = saveSessionState(sessionId, current, homeDir)
    return { state, value: outcome }
  } finally {
    if (locked) {
      try {
        fs.unlinkSync(lockPath)
      } catch {}
    }
  }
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
  const uniq = (arr) => (Array.isArray(arr) ? [...new Set(arr.map(String).filter(Boolean))] : [])
  const nearMisses = uniq(entry.nearMisses)
  const recoveredFromRules = uniq(entry.recoveredFromRules)
  const record = {
    timestamp: Date.now(),
    botName: String(entry.botName || 'unknown'),
    agent: String(entry.agent || 'unknown'),
    layer: String(entry.layer || 'unknown'),
    surface: String(entry.surface || 'unknown'),
    event: String(entry.event || 'unknown'),
    decision: String(entry.decision || 'allow'),
    ...(entry.wouldDecision ? { wouldDecision: String(entry.wouldDecision) } : {}),
    ...(entry.matchSource ? { matchSource: String(entry.matchSource) } : {}),
    ruleIds: uniq(entry.ruleIds),
    ...(nearMisses.length > 0 ? { nearMisses } : {}),
    ...(recoveredFromRules.length > 0 ? { recoveredFromRules } : {}),
    ...(entry.egressMeta && typeof entry.egressMeta === 'object'
      ? {
          egressMeta: {
            chars: Number(entry.egressMeta.chars) || 0,
            urls: Number(entry.egressMeta.urls) || 0,
            files: Number(entry.egressMeta.files) || 0
          }
        }
      : {}),
    summary: scrubbedSummary,
    sessionLockedDown: Boolean(entry.sessionLockedDown)
  }
  fs.appendFileSync(auditPath, JSON.stringify(record) + '\n', { mode: 0o600 })
  return record
}

export function computeGuardInsights(homeDir, policyStore, overrideRecords) {
  let records = []
  if (Array.isArray(overrideRecords)) {
    records = overrideRecords
  } else {
    try {
      const lines = fs.readFileSync(getAuditPath(homeDir), 'utf8').split(/\r?\n/).filter(Boolean)
      for (const line of lines) {
        try {
          records.push(JSON.parse(line))
        } catch {}
      }
    } catch {}
  }

  const store = policyStore && typeof policyStore === 'object' ? policyStore : loadPolicyStore(homeDir)
  const globalRules = Array.isArray(store.globalRules) ? store.globalRules : []
  const botPolicies = store.botPolicies && typeof store.botPolicies === 'object' ? store.botPolicies : {}

  const ruleMetaById = new Map()
  for (const r of globalRules) {
    const v = validateCustomRule(r)
    if (v.ok) ruleMetaById.set(v.rule.id, { label: v.rule.label, kind: v.rule.kind, category: v.rule.category })
  }
  for (const bp of Object.values(botPolicies)) {
    for (const r of bp?.customRules || []) {
      const v = validateCustomRule(r)
      if (v.ok) ruleMetaById.set(v.rule.id, { label: v.rule.label, kind: v.rule.kind, category: v.rule.category })
    }
  }

  let egressAllowedCount = 0
  let nearMissEventCount = 0
  let recoveryCount = 0
  const ruleMap = new Map()
  const nmMap = new Map()
  const burstTimes = new Map()

  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue
    const isDeny = rec.decision === 'deny' || rec.decision === 'block'
    const isWould = rec.wouldDecision === 'deny' || rec.wouldDecision === 'block'
    const bot = String(rec.botName || '').trim() || 'unknown'
    const src = String(rec.matchSource || '').trim() || 'unspecified'

    if (isDeny || isWould) {
      for (const rid of Array.isArray(rec.ruleIds) ? rec.ruleIds : []) {
        let agg = ruleMap.get(rid)
        if (!agg) {
          agg = { deniedCount: 0, recoveredCount: 0, bots: new Set(), sources: new Map() }
          ruleMap.set(rid, agg)
        }
        agg.deniedCount++
        agg.bots.add(bot)
        agg.sources.set(src, (agg.sources.get(src) || 0) + 1)
        const bKey = `${bot}\0${rec.surface || ''}\0${rid}`
        if (!burstTimes.has(bKey)) burstTimes.set(bKey, [])
        burstTimes.get(bKey).push(Number(rec.timestamp) || 0)
      }
    } else if (rec.decision === 'allow') {
      if (rec.egressMeta && typeof rec.egressMeta === 'object') {
        egressAllowedCount++
      }
      if (Array.isArray(rec.nearMisses) && rec.nearMisses.length > 0) {
        nearMissEventCount++
        for (const sig of rec.nearMisses) {
          let agg = nmMap.get(sig)
          if (!agg) {
            agg = { count: 0, bots: new Set(), surfaces: new Set() }
            nmMap.set(sig, agg)
          }
          agg.count++
          agg.bots.add(bot)
          agg.surfaces.add(String(rec.surface || ''))
        }
      }
      if (Array.isArray(rec.recoveredFromRules) && rec.recoveredFromRules.length > 0) {
        recoveryCount++
        for (const rid of rec.recoveredFromRules) {
          let agg = ruleMap.get(rid)
          if (!agg) {
            agg = { deniedCount: 0, recoveredCount: 0, bots: new Set(), sources: new Map() }
            ruleMap.set(rid, agg)
          }
          agg.recoveredCount++
          agg.bots.add(bot)
        }
      }
    }
  }

  const burstRules = new Set()
  for (const [bKey, times] of burstTimes.entries()) {
    if (times.length < 2) continue
    times.sort((a, b) => a - b)
    for (let i = 1; i < times.length; i++) {
      if (times[i] - times[i - 1] <= 30_000) {
        burstRules.add(bKey.split('\0')[2])
        break
      }
    }
  }

  const ruleHits = [...ruleMap.entries()]
    .map(([ruleId, agg]) => {
      const topSources = [...agg.sources.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 3)
        .map(([s]) => s)
      return {
        ruleId,
        isCustom: ruleId.startsWith('CUSTOM-') || ruleMetaById.has(ruleId),
        deniedCount: agg.deniedCount,
        recoveredCount: agg.recoveredCount,
        bots: [...agg.bots].sort(),
        topSources
      }
    })
    .sort((a, b) => b.deniedCount - a.deniedCount || b.recoveredCount - a.recoveredCount || a.ruleId.localeCompare(b.ruleId))

  const nearMissHits = [...nmMap.entries()]
    .map(([signalId, agg]) => ({
      signalId,
      count: agg.count,
      bots: [...agg.bots].sort(),
      surfaces: [...agg.surfaces].sort()
    }))
    .sort((a, b) => b.count - a.count || a.signalId.localeCompare(b.signalId))

  const falsePositiveSuspects = []
  for (const rh of ruleHits) {
    const isBurst = burstRules.has(rh.ruleId)
    if (rh.recoveredCount > 0 || isBurst) {
      const reason =
        rh.recoveredCount > 0 && isBurst
          ? 'retry-recovery-and-repeat-burst'
          : rh.recoveredCount > 0
            ? 'retry-recovery'
            : 'repeat-deny-burst'
      falsePositiveSuspects.push({
        ruleId: rh.ruleId,
        bots: rh.bots,
        deniedCount: rh.deniedCount,
        recoveredCount: rh.recoveredCount,
        topSources: rh.topSources,
        reason
      })
    }
  }

  const promoMap = new Map()
  const dupByPattern = new Map()
  const dupByLabel = new Map()

  for (const [botName, bp] of Object.entries(botPolicies)) {
    for (const r of bp?.customRules || []) {
      if (r?.enabled === false) continue
      const v = validateCustomRule(r)
      if (!v.ok) continue
      const vr = v.rule
      const pKey = `${vr.kind}:${vr.pattern.toLowerCase()}`
      if (!dupByPattern.has(pKey)) {
        dupByPattern.set(pKey, { label: vr.label, kind: vr.kind, category: vr.category, bots: new Set() })
      }
      dupByPattern.get(pKey).bots.add(botName)

      if (!dupByLabel.has(vr.label)) {
        dupByLabel.set(vr.label, { label: vr.label, kind: vr.kind, category: vr.category, bots: new Set() })
      }
      dupByLabel.get(vr.label).bots.add(botName)
    }
  }

  for (const agg of [...dupByPattern.values(), ...dupByLabel.values()]) {
    if (agg.bots.size >= 2) {
      const key = `${agg.label}:${agg.kind}:${agg.category}`
      if (!promoMap.has(key)) {
        promoMap.set(key, {
          label: agg.label,
          kind: agg.kind,
          category: agg.category,
          bots: [...agg.bots].sort(),
          deniedCount: 0,
          reason: 'defined-in-multiple-bots'
        })
      }
    }
  }

  for (const rh of ruleHits) {
    if (!rh.isCustom) continue
    let meta = ruleMetaById.get(rh.ruleId)
    if (!meta) {
      let lbl = rh.ruleId
      if (lbl.startsWith('CUSTOM-')) {
        const rest = lbl.slice('CUSTOM-'.length)
        const dash = rest.lastIndexOf('-')
        if (dash > 0) lbl = rest.slice(0, dash)
      }
      meta = { label: lbl, kind: 'custom', category: 'unknown' }
    }
    const key = `${meta.label}:${meta.kind}:${meta.category}`
    if (rh.bots.length >= 2) {
      if (promoMap.has(key)) {
        const ex = promoMap.get(key)
        ex.deniedCount = Math.max(ex.deniedCount, rh.deniedCount)
        ex.bots = [...new Set([...ex.bots, ...rh.bots])].sort()
      } else {
        promoMap.set(key, {
          label: meta.label,
          kind: meta.kind,
          category: meta.category,
          bots: [...rh.bots],
          deniedCount: rh.deniedCount,
          reason: 'triggered-across-multiple-bots'
        })
      }
    } else if (rh.deniedCount >= 3 && rh.recoveredCount === 0) {
      if (promoMap.has(key)) {
        const ex = promoMap.get(key)
        ex.deniedCount = Math.max(ex.deniedCount, rh.deniedCount)
      } else {
        promoMap.set(key, {
          label: meta.label,
          kind: meta.kind,
          category: meta.category,
          bots: [...rh.bots],
          deniedCount: rh.deniedCount,
          reason: 'proven-custom-rule'
        })
      }
    }
  }

  const promotionCandidates = [...promoMap.values()].sort(
    (a, b) => b.bots.length - a.bots.length || b.deniedCount - a.deniedCount || a.label.localeCompare(b.label)
  )

  return {
    egressAllowedCount,
    nearMissEventCount,
    recoveryCount,
    ruleHits,
    nearMissHits,
    falsePositiveSuspects,
    promotionCandidates
  }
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
