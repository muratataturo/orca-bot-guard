#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { loadPolicyStore } from '../src/core/policy.mjs'
import {
  computeGuardInsights,
  ensureGuardDirs,
  getAuditPath,
  getGuardDir,
  getHomeDir
} from '../src/core/state-audit.mjs'
import { VERSION } from '../src/core/version.mjs'

const DEFAULT_THRESHOLD = 5
const MAX_HISTORY = 50

function getArg(args, name) {
  const idx = args.indexOf(name)
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1]
  const pref = `${name}=`
  const hit = args.find((a) => a.startsWith(pref))
  return hit ? hit.slice(pref.length) : ''
}

function getCursorPath(homeDir) {
  return path.join(getGuardDir(homeDir), 'evolution-cursor.json')
}

function readAuditRecords(homeDir) {
  const auditPath = getAuditPath(homeDir)
  if (!fs.existsSync(auditPath)) return { totalLines: 0, records: [] }
  const lines = fs
    .readFileSync(auditPath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0)
  const records = []
  for (const line of lines) {
    try {
      records.push(JSON.parse(line))
    } catch {
      records.push(null)
    }
  }
  return { totalLines: lines.length, records }
}

function loadCursor(homeDir) {
  const p = getCursorPath(homeDir)
  if (!fs.existsSync(p)) return null
  try {
    const raw = JSON.parse(fs.readFileSync(p, 'utf8'))
    return {
      schemaVersion: 1,
      baselineVersion: String(raw.baselineVersion || VERSION),
      lastReviewedAuditLines: Math.max(0, Number(raw.lastReviewedAuditLines) || 0),
      lastReviewedTimestamp: Math.max(0, Number(raw.lastReviewedTimestamp) || 0),
      reviewedPromotionLabels: Array.isArray(raw.reviewedPromotionLabels)
        ? [...new Set(raw.reviewedPromotionLabels.map(String).filter(Boolean))]
        : [],
      history: Array.isArray(raw.history) ? raw.history : []
    }
  } catch {
    return null
  }
}

function saveCursor(cursor, homeDir) {
  ensureGuardDirs(homeDir)
  const p = getCursorPath(homeDir)
  fs.writeFileSync(p, JSON.stringify(cursor, null, 2) + '\n', { mode: 0o600 })
  try {
    fs.chmodSync(p, 0o600)
  } catch {}
  return cursor
}

function buildDefaultCursor(homeDir) {
  const { totalLines, records } = readAuditRecords(homeDir)
  let lastTs = 0
  for (let i = records.length - 1; i >= 0; i--) {
    if (records[i]?.timestamp) {
      lastTs = Number(records[i].timestamp) || 0
      break
    }
  }
  const policies = loadPolicyStore(homeDir)
  const allTimeInsights = computeGuardInsights(homeDir, policies)
  return {
    schemaVersion: 1,
    baselineVersion: VERSION,
    lastReviewedAuditLines: totalLines,
    lastReviewedTimestamp: lastTs || Date.now(),
    reviewedPromotionLabels: allTimeInsights.promotionCandidates.map((pc) => pc.label),
    history: []
  }
}

function isActionableRecord(rec) {
  if (!rec || typeof rec !== 'object') return false
  if (rec.decision === 'deny' || rec.decision === 'block') return true
  if (rec.wouldDecision === 'deny' || rec.wouldDecision === 'block') return true
  if (rec.decision === 'allow') {
    const hasNm = Array.isArray(rec.nearMisses) && rec.nearMisses.length > 0
    const hasRec = Array.isArray(rec.recoveredFromRules) && rec.recoveredFromRules.length > 0
    if (hasNm || hasRec) return true
  }
  return false
}

function analyzeWindow(homeDir, threshold) {
  const cursor = loadCursor(homeDir) || {
    schemaVersion: 1,
    baselineVersion: VERSION,
    lastReviewedAuditLines: 0,
    lastReviewedTimestamp: 0,
    reviewedPromotionLabels: [],
    history: []
  }
  const { totalLines, records } = readAuditRecords(homeDir)
  const startIdx = totalLines < cursor.lastReviewedAuditLines ? 0 : cursor.lastReviewedAuditLines
  const slice = records.slice(startIdx).filter(Boolean)

  const newActionableRecords = []
  let cleanAllowedSinceCursor = 0
  for (const rec of slice) {
    if (isActionableRecord(rec)) {
      newActionableRecords.push(rec)
    } else if (rec.decision === 'allow') {
      cleanAllowedSinceCursor++
    }
  }

  const policies = loadPolicyStore(homeDir)
  const windowInsights = computeGuardInsights(homeDir, policies, slice)
  const allTimeInsights = computeGuardInsights(homeDir, policies)

  const reviewedSet = new Set(cursor.reviewedPromotionLabels)
  const unreviewedPromotionCandidates = allTimeInsights.promotionCandidates.filter(
    (pc) => !reviewedSet.has(pc.label)
  )
  const actionableCount = newActionableRecords.length + unreviewedPromotionCandidates.length

  const repeatedNearMiss = windowInsights.nearMissHits.filter((nm) => nm.count >= 3)
  let recommendedBump = 'review'
  let bumpRationale = '5+ actionable events accumulated; review patterns to choose no-bump, patch (0.x.y+1), or minor (0.x+1.0).'
  if (unreviewedPromotionCandidates.length > 0) {
    recommendedBump = 'minor'
    bumpRationale = `Unreviewed promotion candidate(s): ${unreviewedPromotionCandidates.map((p) => p.label).join(', ')}`
  } else if (windowInsights.promotionCandidates.length > 0) {
    recommendedBump = 'minor'
    bumpRationale = `Window promotion candidate(s): ${windowInsights.promotionCandidates.map((p) => p.label).join(', ')}`
  } else if (repeatedNearMiss.length > 0) {
    recommendedBump = 'minor'
    bumpRationale = `Repeated near-miss signal(s) >=3x: ${repeatedNearMiss.map((n) => `${n.signalId}(${n.count})`).join(', ')}`
  } else if (windowInsights.falsePositiveSuspects.length > 0) {
    recommendedBump = 'patch'
    bumpRationale = `False-positive/friction suspect(s): ${windowInsights.falsePositiveSuspects.map((f) => f.ruleId).join(', ')}`
  }

  return {
    currentVersion: VERSION,
    threshold,
    totalAuditLines: totalLines,
    actionableCount,
    cleanAllowedSinceCursor,
    cursor,
    newActionableRecords,
    unreviewedPromotionCandidates,
    windowInsights,
    allTimeInsights,
    recommendedBump,
    bumpRationale
  }
}

function main() {
  const args = process.argv.slice(2)
  const cmd = args[0] || 'has-five'
  const homeOverride = getArg(args, '--home')
  const homeDir = getHomeDir(homeOverride || undefined)
  const rawThreshold = Number(getArg(args, '--threshold'))
  const threshold = Number.isFinite(rawThreshold) && rawThreshold >= 1 ? Math.floor(rawThreshold) : DEFAULT_THRESHOLD

  if (cmd === 'init') {
    const reset = args.includes('--reset')
    const existing = loadCursor(homeDir)
    if (existing && !reset) {
      process.stdout.write(JSON.stringify(existing, null, 2) + '\n')
      return
    }
    const next = saveCursor(buildDefaultCursor(homeDir), homeDir)
    process.stdout.write(JSON.stringify(next, null, 2) + '\n')
    return
  }

  if (cmd === 'has-five') {
    const a = analyzeWindow(homeDir, threshold)
    const ready = a.actionableCount >= threshold
    process.stdout.write(
      JSON.stringify({
        ready,
        actionableCount: a.actionableCount,
        threshold,
        currentVersion: a.currentVersion,
        totalAuditLines: a.totalAuditLines,
        lastReviewedAuditLines: a.cursor.lastReviewedAuditLines
      }) + '\n'
    )
    process.exit(ready ? 0 : 1)
  }

  if (cmd === 'report') {
    const a = analyzeWindow(homeDir, threshold)
    process.stdout.write(JSON.stringify(a, null, 2) + '\n')
    return
  }

  if (cmd === 'advance') {
    const decision = getArg(args, '--decision')
    if (!['patch', 'minor', 'no-bump'].includes(decision)) {
      process.stderr.write('Usage: evolution-check.mjs advance --decision <patch|minor|no-bump> [--version <X.Y.Z>] [--note <text>]\n')
      process.exit(2)
    }
    const ver = getArg(args, '--version') || VERSION
    const note = getArg(args, '--note') || ''
    const a = analyzeWindow(homeDir, threshold)
    const mergedLabels = [
      ...new Set([
        ...a.cursor.reviewedPromotionLabels,
        ...a.allTimeInsights.promotionCandidates.map((pc) => pc.label)
      ])
    ]
    const history = [
      ...a.cursor.history,
      {
        timestamp: Date.now(),
        decision,
        version: ver,
        reviewedItems: a.actionableCount,
        note: String(note).slice(0, 300)
      }
    ].slice(-MAX_HISTORY)
    const next = saveCursor(
      {
        schemaVersion: 1,
        baselineVersion: ver,
        lastReviewedAuditLines: a.totalAuditLines,
        lastReviewedTimestamp: Date.now(),
        reviewedPromotionLabels: mergedLabels,
        history
      },
      homeDir
    )
    process.stdout.write(JSON.stringify(next, null, 2) + '\n')
    return
  }

  process.stderr.write(`Unknown command: ${cmd}\n`)
  process.exit(2)
}

main()
