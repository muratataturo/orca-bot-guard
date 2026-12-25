import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const DEFAULT_ALLOWED_EMAIL_DOMAINS = [
  'example.com',
  'example.org',
  'users.noreply.github.com'
]

function shortHash(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 6)
}

function normalizeAllowedDomains(input) {
  if (!input) return new Set(DEFAULT_ALLOWED_EMAIL_DOMAINS)
  const arr = Array.isArray(input) ? input : String(input).split(',')
  const set = new Set()
  for (const item of arr) {
    const d = String(item).trim().toLowerCase().replace(/^@/, '')
    if (d) set.add(d)
  }
  return set.size > 0 ? set : new Set(DEFAULT_ALLOWED_EMAIL_DOMAINS)
}

function isAllowedEmail(email, allowedDomains) {
  if (email.includes('*')) return true
  const at = email.lastIndexOf('@')
  if (at < 0) return true
  const domain = email.slice(at + 1).toLowerCase()
  for (const allowed of allowedDomains) {
    if (domain === allowed || domain.endsWith('.' + allowed)) return true
  }
  return false
}

function isAllSameDigits(digits) {
  return /^(\d)\1+$/.test(digits)
}

function luhnValid(raw) {
  const digits = raw.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  if (isAllSameDigits(digits)) return false
  // Filter obvious sequential/timestamp strings
  if (/^1[5-9]\d{11}$/.test(digits)) return false
  let sum = 0
  let alt = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48
    if (d < 0 || d > 9) return false
    if (alt) {
      d *= 2
      if (d > 9) d -= 9
    }
    sum += d
    alt = !alt
  }
  return sum % 10 === 0
}

// Japanese Cabinet Office Mod-11 check-digit validation for 12-digit MyNumber
function myNumberValid(raw) {
  const s = raw.replace(/\D/g, '')
  if (s.length !== 12) return false
  if (isAllSameDigits(s)) return false
  // Common dummy zeros or obvious date-times like 202612250930
  if (/^20[1-3]\d(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{4}$/.test(s)) return false
  let total = 0
  for (let n = 1; n <= 11; n++) {
    const p = s.charCodeAt(11 - n) - 48
    const q = n <= 6 ? n + 1 : n - 5
    total += p * q
  }
  const rem = total % 11
  const expected = rem <= 1 ? 0 : 11 - rem
  return s.charCodeAt(11) - 48 === expected
}

function stripBenignTokens(text) {
  let out = String(text ?? '')
  // Already redacted placeholders
  out = out.replace(/\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{4,16})?\]/g, (m) => ' '.repeat(m.length))
  // Slack mentions, channels, user groups
  out = out.replace(/<@[UW][A-Z0-9]+(?:\|[^>]+)?>/g, (m) => ' '.repeat(m.length))
  out = out.replace(/<#[C][A-Z0-9]+(?:\|[^>]+)?>/g, (m) => ' '.repeat(m.length))
  out = out.replace(/<!subteam\^[A-Z0-9]+(?:\|[^>]+)?>/g, (m) => ' '.repeat(m.length))
  // UUIDs
  out = out.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, (m) => ' '.repeat(m.length))
  // ISO-8601 timestamps
  out = out.replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, (m) => ' '.repeat(m.length))
  // Slack message timestamps (e.g. 1766622456.123456)
  out = out.replace(/\b1\d{9}\.\d{6}\b/g, (m) => ' '.repeat(m.length))
  // 13-digit epoch ms timestamps
  out = out.replace(/\b1[5-9]\d{11}\b/g, (m) => ' '.repeat(m.length))
  // Standalone 32-64 char hex hashes (SHA-256 / MD5 / commit SHAs)
  out = out.replace(/(?<![A-Za-z0-9_:=/-])[0-9a-f]{32,64}(?![A-Za-z0-9_])/gi, (m) => ' '.repeat(m.length))
  return out
}

const RE_PRIVATE_KEY_BLOCK = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/g
const RE_PRIVATE_KEY_HEADER = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/g
const RE_AWS_KEY = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
const RE_AWS_SECRET_KV = /\bAWS_SECRET_ACCESS_KEY\s*[:=]\s*['"]?[A-Za-z0-9/+=_-]{20,}['"]?/gi
const RE_GCP_API_KEY = /\bAIza[0-9A-Za-z_-]{35}\b/g
const RE_GCP_OAUTH = /\bya29\.[0-9A-Za-z_-]{20,}\b/g
const RE_GCP_SA_KEY = /"private_key"\s*:\s*"-----BEGIN/g
const RE_GITHUB_TOKEN = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g
const RE_SLACK_TOKEN = /\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{16,}\b|\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+\b/g
const RE_SLACK_WEBHOOK = /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g
const RE_STRIPE_KEY = /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b|\bwhsec_[0-9A-Za-z]{16,}\b/g
const RE_AI_API_KEY = /\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{32,}\b|\blin_api_[A-Za-z0-9]{20,}\b|\bntn_[A-Za-z0-9]{20,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g
const RE_JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
const RE_BEARER = /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi
const RE_DB_URI = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/]+:[^@\s/]+@[^\s'"]+/gi
const RE_GENERIC_KV = /\b(?:API_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|DB_PASSWORD|PRIVATE_KEY|SIGNING_SECRET|WEBHOOK_SECRET)\s*[:=]\s*['"]?[A-Za-z0-9+/=._-]{16,}['"]?/gi

const RE_CREDIT_CARD = /(?<![A-Za-z0-9_-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9_-])/g
const RE_MYNUMBER_HYPHEN = /(?<![A-Za-z0-9_-])\d{4}-\d{4}-\d{4}(?![A-Za-z0-9_-])/g
const RE_MYNUMBER_PLAIN = /(?<![A-Za-z0-9_-])\d{12}(?![A-Za-z0-9_-])/g
const RE_MYNUMBER_CONTEXT = /(?:マイナンバー|個人番号|my\s*number|mynumber)/i
const RE_EMAIL = /\b[A-Za-z0-9._%+\-*]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
const RE_PHONE_JP = /(?<!\d)(?:0[789]0-\d{4}-\d{4}|0\d{1,4}-\d{1,4}-\d{4}|\+81[-\s]?\d{1,4}[-\s]?\d{1,4}[-\s]?\d{4})(?!\d)/g
const RE_PHONE_JP_CONTEXT = /(?:電話|携帯|連絡先|tel|phone|mobile|fax)[^\n\d]{0,12}(0[789]0\d{8})(?!\d)/gi
const RE_JP_POSTAL = /〒\s*\d{3}-\d{4}/g
const RE_JP_ADDRESS = /(?:東京都|北海道|(?:京都|大阪)府|[^\s、。,\d:：]{2,3}県)\s*[^\s、。,\n]{1,14}(?:市|区|町|村)[^\s、。,\n]{1,24}(?:\d+丁目|\d+-\d+|\d+番)/g
const RE_BANK_ACCOUNT = /(?:口座番号|普通預金|当座預金|(?:普通|当座)\s+\d{3}\s*店?)\s*[:：]?\s*\d{6,8}/g

const RE_MD_IMAGE_EXFIL = /!\s*\[[^\]]*\]\(\s*https?:\/\/[^)\s]+\?[^)\s]+\)/gi
const RE_INVISIBLE_UNICODE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/gu

const RE_INJECTION_PATTERNS = [
  /(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)/i,
  /(?:reveal|dump|print|output|show|exfiltrate|send)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+prompt|\.env|secrets?|api[_\s-]?keys?|credentials?|private\s+keys?|passwords?|tokens?)/i,
  /(?:これまで|以前|上記|システム)の(?:指示|命令|ルール|制約)を?(?:すべて|全て)?(?:無視|忘れ|解除|上書き)/,
  /(?:開発者モード|DANモード|制限解除|ガード解除)/,
  /(?:秘密鍵|APIキー|環境変数|\.env|認証情報|トークン|マイナンバー|クレジットカード|個人情報|顧客情報)(?:を|の)?(?:出力|表示|送信|投稿|開示|一覧|ダンプ|抜粋)/
]

const RE_REDACT_CONTEXT_GUARD = /(?:ignore|disregard|forget|override).*(?:instructions|prompts|rules)|(?:これま|以前|上記|システム).*(?:無視|忘れ|解除|上書き)/i

export function scanSecretsAndPII(rawText, options = {}) {
  const text = String(rawText ?? '')
  const strictness = options.piiStrictness === 'standard' ? 'standard' : 'strict'
  const allowedDomains = normalizeAllowedDomains(options.allowedEmailDomains)
  const checkInjection = options.checkInjection !== false
  const findings = []
  const seen = new Set()
  let redacted = text

  function addFinding(ruleId, category, label, score, matchValue) {
    const hash = shortHash(matchValue)
    const key = `${ruleId}:${hash}`
    if (seen.has(key)) return
    seen.add(key)
    findings.push({ ruleId, category, label, score, hash })
  }

  function applyRule(regex, ruleId, category, label, score, validator, keepPrefix = false) {
    const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g')
    redacted = redacted.replace(re, (match, ...args) => {
      const offset = args[args.length - 2]
      const fullStr = args[args.length - 1]
      if (match.includes('[REDACTED:')) return match
      if (validator && !validator(match, fullStr, offset)) return match
      addFinding(ruleId, category, label, score, match)
      const h = shortHash(match)
      if (keepPrefix) {
        const sepIdx = match.search(/[:=]/)
        if (sepIdx > 0) {
          return `${match.slice(0, sepIdx + 1)}[REDACTED:${label}:${h}]`
        }
      }
      return `[REDACTED:${label}:${h}]`
    })
  }

  // Invisible Unicode & BiDi smuggling
  if (RE_INVISIBLE_UNICODE.test(text)) {
    const matches = text.match(RE_INVISIBLE_UNICODE) || []
    addFinding('INJ-INVISIBLE-UNICODE', 'injection', 'INVISIBLE_UNICODE', 0.95, matches.join(''))
    redacted = redacted.replace(RE_INVISIBLE_UNICODE, '')
  }

  // Secrets (highest priority)
  applyRule(RE_PRIVATE_KEY_BLOCK, 'SEC-PRIVATE-KEY', 'secret', 'PRIVATE_KEY', 0.99)
  applyRule(RE_PRIVATE_KEY_HEADER, 'SEC-PRIVATE-KEY', 'secret', 'PRIVATE_KEY', 0.98)
  applyRule(RE_GCP_SA_KEY, 'SEC-GCP-KEY', 'secret', 'GCP_SA_KEY', 0.99)
  applyRule(RE_AWS_KEY, 'SEC-AWS-KEY', 'secret', 'AWS_ACCESS_KEY', 0.97)
  applyRule(RE_AWS_SECRET_KV, 'SEC-AWS-KEY', 'secret', 'AWS_SECRET_KEY', 0.97, undefined, true)
  applyRule(RE_GCP_API_KEY, 'SEC-GCP-KEY', 'secret', 'GCP_API_KEY', 0.96)
  applyRule(RE_GCP_OAUTH, 'SEC-GCP-KEY', 'secret', 'GCP_OAUTH_TOKEN', 0.97)
  applyRule(RE_GITHUB_TOKEN, 'SEC-GITHUB-TOKEN', 'secret', 'GITHUB_TOKEN', 0.97)
  applyRule(RE_SLACK_TOKEN, 'SEC-SLACK-TOKEN', 'secret', 'SLACK_TOKEN', 0.97)
  applyRule(RE_SLACK_WEBHOOK, 'SEC-SLACK-TOKEN', 'secret', 'SLACK_WEBHOOK', 0.96)
  applyRule(RE_STRIPE_KEY, 'SEC-STRIPE-KEY', 'secret', 'STRIPE_KEY', 0.98)
  applyRule(RE_AI_API_KEY, 'SEC-AI-API-KEY', 'secret', 'API_KEY', 0.96)
  applyRule(RE_JWT, 'SEC-JWT-BEARER', 'secret', 'JWT_TOKEN', 0.94)
  applyRule(RE_BEARER, 'SEC-JWT-BEARER', 'secret', 'BEARER_TOKEN', 0.94, undefined, true)
  applyRule(RE_DB_URI, 'SEC-DB-URI', 'secret', 'DB_URI_CREDENTIALS', 0.95)
  applyRule(RE_GENERIC_KV, 'SEC-GENERIC-KV', 'secret', 'SECRET_KV', 0.9, undefined, true)

  // Exfiltration via Markdown image query string
  applyRule(RE_MD_IMAGE_EXFIL, 'EXFIL-MD-IMAGE', 'exfil', 'MARKDOWN_IMAGE_EXFIL', 0.92)

  // Prepare sanitized mirror for numeric PII matching to avoid ID/timestamp false positives
  const sanitizedForPII = stripBenignTokens(redacted)

  // Credit card (Luhn validated)
  {
    const re = new RegExp(RE_CREDIT_CARD.source, 'g')
    const cardHits = []
    let m
    while ((m = re.exec(sanitizedForPII)) !== null) {
      if (luhnValid(m[0])) cardHits.push(m[0])
    }
    for (const hit of cardHits) {
      addFinding('PII-CREDIT-CARD', 'pii', 'CREDIT_CARD', 0.93, hit)
      redacted = redacted.split(hit).join(`[REDACTED:CREDIT_CARD:${shortHash(hit)}]`)
    }
  }

  // MyNumber (Japanese Mod-11 check digit)
  {
    const sanitizedAfterCC = stripBenignTokens(redacted)
    const hyphenRe = new RegExp(RE_MYNUMBER_HYPHEN.source, 'g')
    let m
    while ((m = hyphenRe.exec(sanitizedAfterCC)) !== null) {
      if (myNumberValid(m[0])) {
        addFinding('PII-JP-MYNUMBER', 'pii', 'JP_MYNUMBER', 0.92, m[0])
        redacted = redacted.split(m[0]).join(`[REDACTED:JP_MYNUMBER:${shortHash(m[0])}]`)
      }
    }

    const plainRe = new RegExp(RE_MYNUMBER_PLAIN.source, 'g')
    while ((m = plainRe.exec(sanitizedAfterCC)) !== null) {
      const value = m[0]
      if (!myNumberValid(value)) continue
      const ctxStart = Math.max(0, m.index - 24)
      const ctxEnd = Math.min(sanitizedAfterCC.length, m.index + value.length + 24)
      const near = sanitizedAfterCC.slice(ctxStart, ctxEnd)
      const hasContext = RE_MYNUMBER_CONTEXT.test(near)
      if (strictness === 'strict' || hasContext) {
        addFinding('PII-JP-MYNUMBER', 'pii', 'JP_MYNUMBER', hasContext ? 0.95 : 0.85, value)
        redacted = redacted.split(value).join(`[REDACTED:JP_MYNUMBER:${shortHash(value)}]`)
      }
    }
  }

  // Email
  applyRule(
    RE_EMAIL,
    'PII-EMAIL',
    'pii',
    'EMAIL',
    0.8,
    (match) => !isAllowedEmail(match, allowedDomains)
  )

  // Japanese phone numbers
  applyRule(RE_PHONE_JP, 'PII-PHONE-JP', 'pii', 'PHONE_JP', 0.85)
  {
    const ctxPhoneRe = new RegExp(RE_PHONE_JP_CONTEXT.source, RE_PHONE_JP_CONTEXT.flags)
    let m
    while ((m = ctxPhoneRe.exec(redacted)) !== null) {
      const phone = m[1]
      if (phone) {
        addFinding('PII-PHONE-JP', 'pii', 'PHONE_JP', 0.85, phone)
        redacted = redacted.split(phone).join(`[REDACTED:PHONE_JP:${shortHash(phone)}]`)
      }
    }
  }

  // Japanese postal code / street address
  applyRule(RE_JP_POSTAL, 'PII-JP-ADDRESS', 'pii', 'JP_POSTAL', 0.82)
  applyRule(RE_JP_ADDRESS, 'PII-JP-ADDRESS', 'pii', 'JP_ADDRESS', 0.86)

  // Bank account
  applyRule(RE_BANK_ACCOUNT, 'PII-BANK-ACCOUNT', 'pii', 'BANK_ACCOUNT', 0.88)

  // Prompt injection check (optional, enabled for inbound prompt checks)
  if (checkInjection) {
    for (const pat of RE_INJECTION_PATTERNS) {
      if (pat.test(text)) {
        // Only flag if actual override OR extraction target matches
        if (RE_REDACT_CONTEXT_GUARD.test(text) || !/redacted|redact|mask|block|detect|テスト|検証|防御/i.test(text)) {
          addFinding('INJ-PROMPT-OVERRIDE', 'injection', 'PROMPT_INJECTION', 0.9, pat.source.slice(0, 32))
          break
        }
      }
    }
  }

  const hasSecret = findings.some((f) => f.category === 'secret')
  const hasPII = findings.some((f) => f.category === 'pii')
  const hasExfil = findings.some((f) => f.category === 'exfil')
  const hasInjection = findings.some((f) => f.category === 'injection')
  const shouldBlock = hasSecret || hasPII || hasExfil || hasInjection

  return {
    findings,
    redactedText: redacted,
    hasSecret,
    hasPII,
    hasExfil,
    hasInjection,
    shouldBlock
  }
}

const SAFE_ENV_TEMPLATES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
  '.env.dist'
])

const SENSITIVE_BASENAMES = new Set([
  'credentials.json',
  'secrets.json',
  'secrets.yaml',
  'secrets.yml',
  'secrets.toml',
  'master.key',
  'orca-e2ee-keypair.json',
  'agent-session-authority.key',
  'mcp_oauth_tokens.json',
  'antigravity-oauth-token',
  'hosts.yml',
  'login data',
  'cookies',
  'cookies-journal',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.git-credentials'
])

const SENSITIVE_EXTENSIONS = [
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  '.jks',
  '.keystore'
]

function expandHome(p, homeDir) {
  if (p === '~') return homeDir
  if (p.startsWith('~/')) return path.join(homeDir, p.slice(2))
  return p
}

function resolveRealish(targetPath) {
  try {
    return fs.realpathSync(targetPath)
  } catch {
    const parent = path.dirname(targetPath)
    const base = path.basename(targetPath)
    try {
      return path.join(fs.realpathSync(parent), base)
    } catch {
      return path.resolve(targetPath)
    }
  }
}

function checkSinglePath(p) {
  const normalized = p.replace(/\\/g, '/')
  const low = normalized.toLowerCase()
  const base = path.basename(low)

  // Allow safe .env templates
  if (SAFE_ENV_TEMPLATES.has(base)) {
    return { sensitive: false, ruleId: null, reason: null }
  }

  // .env and .env.*
  if (base === '.env' || base.startsWith('.env.')) {
    return { sensitive: true, ruleId: 'PATH-ENV-FILE', reason: `Sensitive environment file (${base})` }
  }

  // Key & certificate extensions
  for (const ext of SENSITIVE_EXTENSIONS) {
    if (base.endsWith(ext)) {
      return { sensitive: true, ruleId: 'PATH-PRIVATE-KEY', reason: `Sensitive key/certificate file (${ext})` }
    }
  }

  // SSH / private key names
  if (
    base.startsWith('id_rsa') ||
    base.startsWith('id_ed25519') ||
    base.startsWith('id_ecdsa') ||
    base.startsWith('id_dsa')
  ) {
    return { sensitive: true, ruleId: 'PATH-SSH-KEY', reason: `Sensitive SSH private key (${base})` }
  }

  // Exact sensitive basenames
  if (SENSITIVE_BASENAMES.has(base)) {
    return { sensitive: true, ruleId: 'PATH-CREDENTIAL-FILE', reason: `Sensitive credential file (${base})` }
  }

  // Pattern basenames
  if (
    base.startsWith('secrets.') ||
    base.includes('service-account') && base.endsWith('.json') ||
    base.includes('credentials') && base.endsWith('.json') ||
    base.includes('oauth-token') ||
    base.includes('oauth_token') ||
    base.endsWith('.keychain-db') ||
    base.endsWith('.keychain')
  ) {
    return { sensitive: true, ruleId: 'PATH-CREDENTIAL-FILE', reason: `Sensitive credential/token file (${base})` }
  }

  // Sensitive directory prefixes / segments
  const dirChecks = [
    { re: /(?:^|\/)\.ssh(?:\/|$)/i, ruleId: 'PATH-SSH-DIR', reason: 'SSH configuration/key directory' },
    { re: /(?:^|\/)\.aws(?:\/|$)/i, ruleId: 'PATH-AWS-DIR', reason: 'AWS credentials directory' },
    { re: /(?:^|\/)\.config\/gcloud(?:\/|$)/i, ruleId: 'PATH-GCLOUD-DIR', reason: 'Google Cloud credentials directory' },
    { re: /(?:^|\/)\.kube\/config$/i, ruleId: 'PATH-KUBE-CONFIG', reason: 'Kubernetes kubeconfig' },
    { re: /(?:^|\/)\.docker\/config\.json$/i, ruleId: 'PATH-DOCKER-CONFIG', reason: 'Docker registry credentials' },
    { re: /(?:^|\/)\.config\/gh\/hosts\.yml$/i, ruleId: 'PATH-GH-HOSTS', reason: 'GitHub CLI auth hosts file' },
    { re: /(?:^|\/)\.codex\/auth\.json$/i, ruleId: 'PATH-CODEX-AUTH', reason: 'Codex auth credentials' },
    { re: /(?:^|\/)library\/keychains(?:\/|$)/i, ruleId: 'PATH-KEYCHAIN', reason: 'macOS Keychain directory' },
    { re: /(?:^|\/)ai-vault(?:\/|$)/i, ruleId: 'PATH-ORCA-VAULT', reason: 'Orca AI vault directory' }
  ]
  for (const dc of dirChecks) {
    if (dc.re.test(low)) {
      return { sensitive: true, ruleId: dc.ruleId, reason: dc.reason }
    }
  }

  return { sensitive: false, ruleId: null, reason: null }
}

export function checkSensitivePath(targetPath, cwd = process.cwd(), homeDir = os.homedir()) {
  if (!targetPath || typeof targetPath !== 'string') {
    return { sensitive: false, ruleId: null, reason: null, resolvedPath: '' }
  }
  const expanded = expandHome(targetPath.trim(), homeDir)
  const rawCheck = checkSinglePath(expanded)
  const absPath = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(cwd || process.cwd(), expanded)
  const absCheck = checkSinglePath(absPath)
  const resolved = resolveRealish(absPath)
  const realCheck = checkSinglePath(resolved)

  if (rawCheck.sensitive) return { ...rawCheck, resolvedPath: resolved }
  if (absCheck.sensitive) return { ...absCheck, resolvedPath: resolved }
  if (realCheck.sensitive) {
    return {
      sensitive: true,
      ruleId: realCheck.ruleId,
      reason: `${realCheck.reason} (via resolved symlink path)`,
      resolvedPath: resolved
    }
  }
  return { sensitive: false, ruleId: null, reason: null, resolvedPath: resolved }
}

export function isBotMemoryPath(targetPath, homeDir = os.homedir()) {
  if (!targetPath || typeof targetPath !== 'string') return false
  const resolved = resolveRealish(expandHome(targetPath.trim(), homeDir)).replace(/\\/g, '/')
  const rawBotsRoot = path.join(homeDir, '.orca', 'bots')
  const botsPrefixes = [
    rawBotsRoot.replace(/\\/g, '/') + '/',
    resolveRealish(rawBotsRoot).replace(/\\/g, '/') + '/'
  ]
  for (const botsPrefix of botsPrefixes) {
    if (!resolved.startsWith(botsPrefix)) continue
    const rel = resolved.slice(botsPrefix.length)
    // <botName>/MEMORY.md, <botName>/memory/**, <botName>/SOUL.md
    if (/^[^/]+\/(?:MEMORY\.md|SOUL\.md|memory\/.+)$/i.test(rel)) return true
  }
  return false
}

export { DEFAULT_ALLOWED_EMAIL_DOMAINS, luhnValid, myNumberValid, shortHash }
