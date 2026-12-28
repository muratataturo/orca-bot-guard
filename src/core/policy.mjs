import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { getGuardDir, getHomeDir } from './state-audit.mjs'

export const EMPTY_EMAIL_ALLOWLIST_SENTINEL = '__NONE__'

export function createEmptyPolicyStore() {
  return {
    schemaVersion: 1,
    globalRules: [],
    botPolicies: {}
  }
}

export function sanitizeRuleLabel(raw) {
  const cleaned = String(raw ?? '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32)
  return cleaned || 'CUSTOM'
}

export function shortPolicyHash(value) {
  return crypto.createHash('sha256').update(String(value ?? '')).digest('hex').slice(0, 8)
}

export function escapeRegexLiteral(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function validateCustomRule(input) {
  if (!input || typeof input !== 'object') {
    return { ok: false, error: 'Rule must be an object.' }
  }
  const kind = input.kind === 'regex' ? 'regex' : input.kind === 'keyword' ? 'keyword' : ''
  if (!kind) {
    return { ok: false, error: 'Rule kind must be "keyword" or "regex".' }
  }
  const category = input.category === 'pii' ? 'pii' : input.category === 'secret' ? 'secret' : ''
  if (!category) {
    return { ok: false, error: 'Rule category must be "secret" or "pii".' }
  }
  const pattern = String(input.pattern ?? '').trim()
  const maxLen = kind === 'keyword' ? 128 : 256
  if (pattern.length < 2 || pattern.length > maxLen) {
    return {
      ok: false,
      error: `Pattern length must be between 2 and ${maxLen} characters.`
    }
  }
  const caseInsensitive = Boolean(input.caseInsensitive)
  const label = sanitizeRuleLabel(input.label)

  if (kind === 'regex') {
    // Reject backreferences & lookarounds (Rust regex parity + linear-time guarantee)
    if (/\\[1-9]|\\k</.test(pattern)) {
      return { ok: false, error: 'Backreferences (e.g. \\1) are not allowed for linear-time safety.' }
    }
    if (/\(\?(?:=|<[=!]|!)/.test(pattern)) {
      return { ok: false, error: 'Lookarounds (?=, ?!, ?<=, ?<!) are not allowed for linear-time safety.' }
    }
    // Reject nested quantifiers / star-height > 1 (ReDoS guard in V8)
    // Strip non-capturing group markers `(?:` -> `(` before checking so safe `(?:a|b)?` passes
    const nestedCheck = pattern.replaceAll('(?:', '(')
    if (/\([^()]*[+*?{][^()]*\)\s*(?:[+*?]|\{\d)/.test(nestedCheck)) {
      return { ok: false, error: 'Nested quantifiers (e.g. (a+)+) are not allowed due to ReDoS risk.' }
    }
    try {
      const re = new RegExp(pattern, caseInsensitive ? 'i' : '')
      if (re.test('')) {
        return { ok: false, error: 'Regex pattern must not match an empty string.' }
      }
    } catch (err) {
      return {
        ok: false,
        error: `Invalid regex: ${err instanceof Error ? err.message : String(err)}`
      }
    }
  }

  const rawId = typeof input.id === 'string' && input.id.trim() ? input.id.trim() : ''
  const id = rawId || `CUSTOM-${label}-${shortPolicyHash(`${kind}:${category}:${caseInsensitive}:${pattern}`)}`

  return {
    ok: true,
    rule: {
      id,
      kind,
      category,
      pattern,
      label,
      caseInsensitive,
      enabled: input.enabled !== false
    }
  }
}

export function normalizeBotPolicy(botName, input) {
  const name = String(botName ?? '').trim()
  const raw = input && typeof input === 'object' ? input : {}
  const mode =
    raw.mode === 'enforce' || raw.mode === 'audit-only' ? raw.mode : 'inherit'
  const piiStrictness =
    raw.piiStrictness === 'strict' || raw.piiStrictness === 'standard'
      ? raw.piiStrictness
      : 'inherit'
  const emailDomainPolicy = raw.emailDomainPolicy === 'replace' ? 'replace' : 'extend'
  const allowedEmailDomains = String(raw.allowedEmailDomains ?? '')
    .split(',')
    .map((d) => d.trim().toLowerCase().replace(/^@/, ''))
    .filter(Boolean)
    .join(',')

  const customRules = []
  if (Array.isArray(raw.customRules)) {
    for (const r of raw.customRules) {
      const v = validateCustomRule(r)
      if (v.ok) customRules.push(v.rule)
    }
  }

  return {
    botName: name,
    mode,
    piiStrictness,
    emailDomainPolicy,
    allowedEmailDomains,
    customRules
  }
}

export function getPoliciesDir(homeDir) {
  return path.join(getGuardDir(homeDir), 'policies')
}

export function botPolicyFilename(botName) {
  const name = String(botName ?? '').trim()
  if (/^[A-Za-z0-9._-]+$/.test(name) && name !== '_global' && name !== '.' && name !== '..') {
    return `${name}.json`
  }
  return `bot_${shortPolicyHash(name)}.json`
}

function readJsonFileSafe(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'))
  } catch {
    return null
  }
}

export function loadPolicyStore(homeDir) {
  const home = getHomeDir(homeDir)
  const dir = getPoliciesDir(home)
  const store = createEmptyPolicyStore()
  if (!fs.existsSync(dir)) return store

  const globalCfg = readJsonFileSafe(path.join(dir, '_global.json'))
  if (globalCfg && Array.isArray(globalCfg.customRules)) {
    for (const r of globalCfg.customRules) {
      const v = validateCustomRule(r)
      if (v.ok) store.globalRules.push(v.rule)
    }
  }

  try {
    for (const entry of fs.readdirSync(dir)) {
      if (!entry.endsWith('.json') || entry === '_global.json') continue
      const parsed = readJsonFileSafe(path.join(dir, entry))
      if (!parsed || typeof parsed !== 'object') continue
      const fallbackName = entry.slice(0, -5)
      const botName = String(parsed.botName || fallbackName).trim()
      if (!botName) continue
      store.botPolicies[botName] = normalizeBotPolicy(botName, parsed)
    }
  } catch {}

  return store
}

export function savePolicyStoreToDisk(store, homeDir) {
  const home = getHomeDir(homeDir)
  const dir = getPoliciesDir(home)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })

  const globalRules = []
  if (Array.isArray(store?.globalRules)) {
    for (const r of store.globalRules) {
      const v = validateCustomRule(r)
      if (v.ok) globalRules.push(v.rule)
    }
  }
  fs.writeFileSync(
    path.join(dir, '_global.json'),
    JSON.stringify({ schemaVersion: 1, customRules: globalRules }, null, 2) + '\n',
    { mode: 0o600 }
  )

  const keepFiles = new Set(['_global.json'])
  const botPolicies = store?.botPolicies && typeof store.botPolicies === 'object' ? store.botPolicies : {}
  for (const [botName, rawPolicy] of Object.entries(botPolicies)) {
    if (!botName || !botName.trim()) continue
    const norm = normalizeBotPolicy(botName, rawPolicy)
    const fname = botPolicyFilename(norm.botName)
    keepFiles.add(fname)
    fs.writeFileSync(
      path.join(dir, fname),
      JSON.stringify({ schemaVersion: 1, ...norm }, null, 2) + '\n',
      { mode: 0o600 }
    )
  }

  try {
    for (const existing of fs.readdirSync(dir)) {
      if (!existing.endsWith('.json')) continue
      if (!keepFiles.has(existing)) {
        try {
          fs.unlinkSync(path.join(dir, existing))
        } catch {}
      }
    }
  } catch {}

  return loadPolicyStore(home)
}

function splitDomains(input) {
  if (!input) return []
  const arr = Array.isArray(input) ? input : String(input).split(',')
  const seen = new Set()
  const out = []
  for (const item of arr) {
    const d = String(item).trim().toLowerCase().replace(/^@/, '')
    if (d && d !== EMPTY_EMAIL_ALLOWLIST_SENTINEL.toLowerCase() && !seen.has(d)) {
      seen.add(d)
      out.push(d)
    }
  }
  return out
}

export function resolveEffectivePolicy({ baseConfig = {}, policyStore = null, botName = '' } = {}) {
  const store = policyStore && typeof policyStore === 'object' ? policyStore : createEmptyPolicyStore()
  const cleanBot = String(botName ?? '').trim()
  const botPolicy = cleanBot && store.botPolicies ? store.botPolicies[cleanBot] : null

  const mode =
    botPolicy && (botPolicy.mode === 'enforce' || botPolicy.mode === 'audit-only')
      ? botPolicy.mode
      : baseConfig.mode === 'audit-only'
        ? 'audit-only'
        : 'enforce'

  const piiStrictness =
    botPolicy && (botPolicy.piiStrictness === 'strict' || botPolicy.piiStrictness === 'standard')
      ? botPolicy.piiStrictness
      : baseConfig.piiStrictness === 'standard'
        ? 'standard'
        : 'strict'

  const baseDomains = splitDomains(baseConfig.allowedEmailDomains)
  const botDomains = splitDomains(botPolicy?.allowedEmailDomains)
  let allowedEmailDomains
  if (botPolicy && botPolicy.emailDomainPolicy === 'replace') {
    allowedEmailDomains = botDomains.length === 0 ? EMPTY_EMAIL_ALLOWLIST_SENTINEL : botDomains.join(',')
  } else {
    allowedEmailDomains = [...new Set([...baseDomains, ...botDomains])].join(',')
  }

  const customRules = [
    ...(Array.isArray(store.globalRules) ? store.globalRules : []),
    ...(Array.isArray(botPolicy?.customRules) ? botPolicy.customRules : [])
  ].filter((r) => r && r.enabled !== false)

  return {
    botName: cleanBot,
    mode,
    piiStrictness,
    allowedEmailDomains,
    customRules,
    hasBotOverride: Boolean(botPolicy)
  }
}

export function mergePolicyStores(diskStore, memoryStore) {
  const d = diskStore && typeof diskStore === 'object' ? diskStore : createEmptyPolicyStore()
  const m = memoryStore && typeof memoryStore === 'object' ? memoryStore : createEmptyPolicyStore()
  const hasDisk = (d.globalRules?.length || 0) > 0 || Object.keys(d.botPolicies || {}).length > 0
  if (hasDisk) return d
  return m
}
