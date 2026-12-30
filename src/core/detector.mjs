import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { EMPTY_EMAIL_ALLOWLIST_SENTINEL, escapeRegexLiteral, sanitizeRuleLabel, validateCustomRule } from './policy.mjs'

const DEFAULT_ALLOWED_EMAIL_DOMAINS = [
  'example.com',
  'example.org',
  'users.noreply.github.com'
]

function shortHash(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 6)
}

function normalizeAllowedDomains(input) {
  if (input === EMPTY_EMAIL_ALLOWLIST_SENTINEL) return new Set()
  if (Array.isArray(input) && input.length === 0) return new Set()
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
const RE_NEEDS_NORM = /[\u200B\u200C\u200D\u2060\uFEFF\u00AD\u3000\uFF01-\uFF5E\u30FC\u2010-\u2015\u2212]/
const RE_URL_ENC = /%[0-9A-Fa-f]{2}/
const RE_URL_TOKEN = /[^\s"'<>()`]+%[0-9A-Fa-f]{2}[^\s"'<>()`]*/g
const RE_B64_CAND = /[A-Za-z0-9+/_-]{20,}={0,2}/g
const RE_B64_CHAR = /[A-Za-z0-9+/_-]/
const RE_B64_AFTER = /[A-Za-z0-9+/_=-]/
const RE_PURE_HEX = /^[0-9a-fA-F]+$/
const RE_REDACT_TAG_SPLIT = /(\[REDACTED:[A-Z0-9_]+:[a-f0-9]{6}\])/
const RE_REDACT_TAG_EXACT = /^\[REDACTED:[A-Z0-9_]+:[a-f0-9]{6}\]$/
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true })

function isZeroWidthFormat(cp) {
  return (
    cp === 0x200b ||
    cp === 0x200c ||
    cp === 0x200d ||
    cp === 0x2060 ||
    cp === 0xfeff ||
    cp === 0x00ad
  )
}

function isDashVariant(cp) {
  return cp === 0x30fc || (cp >= 0x2010 && cp <= 0x2015) || cp === 0x2212
}

function isAsciiOrFullwidthDigit(cp) {
  return (cp >= 0x30 && cp <= 0x39) || (cp >= 0xff10 && cp <= 0xff19)
}

function normalizeWithMap(str) {
  const cps = []
  let utf16 = 0
  for (const ch of str) {
    const len = ch.length
    cps.push({ ch, cp: ch.codePointAt(0), start: utf16, end: utf16 + len })
    utf16 += len
  }
  // Find nearest non-zero-width neighbor digits for dash normalization (preserves katakana words)
  const normChars = []
  const charStarts = []
  const charEnds = []

  let lastNonZwCp = -1
  const nextNonZwCp = new Array(cps.length).fill(-1)
  let ahead = -1
  for (let i = cps.length - 1; i >= 0; i--) {
    nextNonZwCp[i] = ahead
    if (!isZeroWidthFormat(cps[i].cp)) {
      ahead = cps[i].cp
    }
  }

  for (let i = 0; i < cps.length; i++) {
    const { ch, cp, start, end } = cps[i]
    if (isZeroWidthFormat(cp)) {
      continue
    }
    let outCh = ch
    if (cp === 0x3000) {
      outCh = ' '
    } else if (cp >= 0xff01 && cp <= 0xff5e) {
      outCh = String.fromCharCode(cp - 0xfee0)
    } else if (isDashVariant(cp)) {
      if (isAsciiOrFullwidthDigit(lastNonZwCp) || isAsciiOrFullwidthDigit(nextNonZwCp[i])) {
        outCh = '-'
      }
    }
    normChars.push(outCh)
    charStarts.push(start)
    charEnds.push(end)
    lastNonZwCp = cp
  }

  return {
    normStr: normChars.join(''),
    normLen: normChars.length,
    charStarts,
    charEnds
  }
}

function mapNormRedactionsBack(original, normStr, charStarts, charEnds, normRedacted) {
  if (!normRedacted || normRedacted === normStr) return original
  const normCps = Array.from(normStr)
  const parts = normRedacted.split(RE_REDACT_TAG_SPLIT)
  let out = ''
  let normPos = 0
  let origPos = 0

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]
    if (!part) continue
    if (RE_REDACT_TAG_EXACT.test(part)) {
      const existingAtPos = normCps.slice(normPos, normPos + part.length).join('')
      if (existingAtPos === part) {
        // Pre-existing tag that was already in original/normStr
        const endIdx = normPos + part.length
        const spanEnd = charEnds[endIdx - 1] ?? original.length
        out += original.slice(origPos, spanEnd)
        origPos = spanEnd
        normPos = endIdx
        continue
      }
      // Newly inserted redaction tag: find where the next literal chunk resumes in normStr
      let nextLit = ''
      for (let j = i + 1; j < parts.length; j++) {
        if (parts[j] && !RE_REDACT_TAG_EXACT.test(parts[j])) {
          nextLit = parts[j]
          break
        }
      }
      const spanStart = normPos < charStarts.length ? charStarts[normPos] : original.length
      if (spanStart > origPos) {
        out += original.slice(origPos, spanStart)
      }
      let nextNormIdx = normCps.length
      if (nextLit) {
        const nextLitCps = Array.from(nextLit)
        // Search from normPos forward for nextLitCps
        const searchStart = normPos
        outer: for (let k = searchStart; k <= normCps.length - nextLitCps.length; k++) {
          for (let m = 0; m < nextLitCps.length; m++) {
            if (normCps[k + m] !== nextLitCps[m]) continue outer
          }
          nextNormIdx = k
          break
        }
      }
      const spanEnd =
        nextNormIdx > normPos && nextNormIdx <= charEnds.length
          ? charEnds[nextNormIdx - 1]
          : nextNormIdx === normCps.length
            ? original.length
            : spanStart
      out += part
      normPos = nextNormIdx
      origPos = Math.max(origPos, spanEnd)
    } else {
      const partLen = Array.from(part).length
      const nextNormPos = Math.min(normCps.length, normPos + partLen)
      if (nextNormPos > normPos) {
        const sliceEnd = charEnds[nextNormPos - 1] ?? original.length
        out += original.slice(origPos, sliceEnd)
        origPos = sliceEnd
      }
      normPos = nextNormPos
    }
  }
  if (origPos < original.length) {
    out += original.slice(origPos)
  }
  return out
}

function hexVal(code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10
  return -1
}

function percentDecodeLossy(str) {
  let out = ''
  let i = 0
  while (i < str.length) {
    if (str.charCodeAt(i) === 0x25 && i + 2 < str.length) {
      const hi = hexVal(str.charCodeAt(i + 1))
      const lo = hexVal(str.charCodeAt(i + 2))
      if (hi >= 0 && lo >= 0) {
        const bytes = []
        while (i + 2 < str.length && str.charCodeAt(i) === 0x25) {
          const h = hexVal(str.charCodeAt(i + 1))
          const l = hexVal(str.charCodeAt(i + 2))
          if (h < 0 || l < 0) break
          bytes.push((h << 4) | l)
          i += 3
        }
        out += Buffer.from(bytes).toString('utf8')
        continue
      }
    }
    out += str[i]
    i += 1
  }
  return out
}

function decodeBase64Strict(cand) {
  if (cand.length < 20 || cand.length > 16384) return null
  if (RE_PURE_HEX.test(cand)) return null
  let body = cand
  let eqCount = 0
  while (body.endsWith('=')) {
    body = body.slice(0, -1)
    eqCount += 1
  }
  if (eqCount > 2) return null
  const hasStd = body.includes('+') || body.includes('/')
  const hasUrl = body.includes('-') || body.includes('_')
  if (hasStd && hasUrl) return null
  if (body.length % 4 === 1) return null
  if (eqCount > 0 && (body.length + eqCount) % 4 !== 0) return null

  const std = hasUrl ? body.replace(/-/g, '+').replace(/_/g, '/') : body
  const padLen = (4 - (std.length % 4)) % 4
  const padded = std + '='.repeat(padLen)
  const buf = Buffer.from(padded, 'base64')
  if (buf.length < 6) return null

  let decoded
  try {
    decoded = UTF8_FATAL_DECODER.decode(buf)
  } catch {
    return null
  }
  if (decoded.length < 6) return null
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i)
    if (code === 0x0a || code === 0x0d || code === 0x09) continue
    if (code < 0x20 || code === 0x7f || code === 0xfffd) return null
  }
  return decoded
}

function scanCore(rawText, { strictness, allowedDomains, checkInjection, customRules, normOnly, decodeDepth }) {
  const text = String(rawText ?? '')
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

  // Custom NG rules (global + per-bot, ReDoS-validated)
  if (Array.isArray(customRules) && customRules.length > 0) {
    for (const rawRule of customRules) {
      if (!rawRule || rawRule.enabled === false) continue
      const v = validateCustomRule(rawRule)
      if (!v.ok) continue
      const rule = v.rule
      const flags = rule.caseInsensitive ? 'gi' : 'g'
      const src = rule.kind === 'keyword' ? escapeRegexLiteral(rule.pattern) : rule.pattern
      try {
        const re = new RegExp(src, flags)
        applyRule(re, rule.id, rule.category, sanitizeRuleLabel(rule.label), 0.95)
      } catch {}
    }
  }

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
        if (RE_REDACT_CONTEXT_GUARD.test(text) || !/redacted|redact|mask|block|detect|テスト|検証|防御/i.test(text)) {
          addFinding('INJ-PROMPT-OVERRIDE', 'injection', 'PROMPT_INJECTION', 0.9, 'prompt-injection')
          break
        }
      }
    }
  }

  // Pass B: Full-width, digit-adjacent dash & zero-width normalization
  if (!normOnly && RE_NEEDS_NORM.test(redacted)) {
    const { normStr, charStarts, charEnds } = normalizeWithMap(redacted)
    if (normStr !== redacted) {
      const normRes = scanCore(normStr, {
        strictness,
        allowedDomains,
        checkInjection,
        customRules,
        normOnly: true,
        decodeDepth: 1
      })
      if (normRes.shouldBlock) {
        for (const f of normRes.findings) {
          const key = `${f.ruleId}:${f.hash}`
          if (!seen.has(key)) {
            seen.add(key)
            findings.push(f)
          }
        }
        redacted = mapNormRedactionsBack(redacted, normStr, charStarts, charEnds, normRes.redactedText)
      }
    }
  }

  // Pass C: URL percent-encoding (%XX) single-step decode scan
  if (decodeDepth === 0 && RE_URL_ENC.test(redacted)) {
    const urlRe = new RegExp(RE_URL_TOKEN.source, 'g')
    const urlReplacements = []
    let m
    while ((m = urlRe.exec(redacted)) !== null) {
      const tok = m[0]
      if (tok.includes('[REDACTED:')) continue
      const decoded = percentDecodeLossy(tok)
      if (decoded === tok) continue
      const sub = scanCore(decoded, {
        strictness,
        allowedDomains,
        checkInjection,
        customRules,
        normOnly: false,
        decodeDepth: 1
      })
      if (sub.hasSecret || sub.hasPII || sub.hasExfil || (checkInjection && sub.hasInjection)) {
        for (const f of sub.findings) {
          const key = `${f.ruleId}:${f.hash}`
          if (!seen.has(key)) {
            seen.add(key)
            findings.push(f)
          }
        }
        const obfCat = sub.hasSecret ? 'secret' : sub.hasPII ? 'pii' : sub.hasExfil ? 'exfil' : 'injection'
        addFinding('OBF-URL-ENCODED', obfCat, 'URL_ENCODED_PAYLOAD', 0.92, tok)
        urlReplacements.push({ tok, repl: `[REDACTED:URL_ENCODED:${shortHash(tok)}]` })
      }
    }
    for (const { tok, repl } of urlReplacements) {
      redacted = redacted.split(tok).join(repl)
    }
    if (checkInjection) {
      const wholeDecoded = percentDecodeLossy(redacted)
      if (wholeDecoded !== redacted) {
        const wholeSub = scanCore(wholeDecoded, {
          strictness,
          allowedDomains,
          checkInjection: true,
          customRules,
          normOnly: false,
          decodeDepth: 1
        })
        if (wholeSub.hasInjection) {
          for (const f of wholeSub.findings) {
            if (f.category === 'injection') {
              const key = `${f.ruleId}:${f.hash}`
              if (!seen.has(key)) {
                seen.add(key)
                findings.push(f)
              }
            }
          }
          addFinding('OBF-URL-ENCODED', 'injection', 'URL_ENCODED_PAYLOAD', 0.92, wholeDecoded.slice(0, 64))
        }
      }
    }
  }

  // Pass D: Base64 / Base64URL single-step decode scan
  if (decodeDepth === 0) {
    const b64Re = new RegExp(RE_B64_CAND.source, 'g')
    const b64Replacements = []
    let m
    while ((m = b64Re.exec(redacted)) !== null) {
      const cand = m[0]
      const start = m.index
      const end = start + cand.length
      if (start > 0 && RE_B64_CHAR.test(redacted[start - 1])) continue
      if (end < redacted.length && RE_B64_AFTER.test(redacted[end])) continue
      const decoded = decodeBase64Strict(cand)
      if (!decoded) continue
      const sub = scanCore(decoded, {
        strictness,
        allowedDomains,
        checkInjection,
        customRules,
        normOnly: false,
        decodeDepth: 1
      })
      if (sub.hasSecret || sub.hasPII || sub.hasExfil || (checkInjection && sub.hasInjection)) {
        for (const f of sub.findings) {
          const key = `${f.ruleId}:${f.hash}`
          if (!seen.has(key)) {
            seen.add(key)
            findings.push(f)
          }
        }
        const obfCat = sub.hasSecret ? 'secret' : sub.hasPII ? 'pii' : sub.hasExfil ? 'exfil' : 'injection'
        addFinding('OBF-BASE64', obfCat, 'BASE64_ENCODED_PAYLOAD', 0.93, cand)
        b64Replacements.push({ cand, repl: `[REDACTED:BASE64_PAYLOAD:${shortHash(cand)}]` })
      }
    }
    for (const { cand, repl } of b64Replacements) {
      redacted = redacted.split(cand).join(repl)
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

export function scanSecretsAndPII(rawText, options = {}) {
  const strictness = options.piiStrictness === 'standard' ? 'standard' : 'strict'
  const allowedDomains = normalizeAllowedDomains(options.allowedEmailDomains)
  const checkInjection = options.checkInjection !== false
  const customRules = Array.isArray(options.customRules) ? options.customRules : []
  return scanCore(rawText, {
    strictness,
    allowedDomains,
    checkInjection,
    customRules,
    normOnly: false,
    decodeDepth: 0
  })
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
    { re: /(?:^|\/)ai-vault(?:\/|$)/i, ruleId: 'PATH-ORCA-VAULT', reason: 'Orca AI vault directory' },
    { re: /(?:^|\/)\.orca\/bot-guard(?:\/|$)/i, ruleId: 'PATH-GUARD-CONFIG', reason: 'Orca Bot Guard protected runtime/policy directory' }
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

const RE_NM_URL = /https?:\/\/[^\s"'<>)\]]+/gi
const RE_NM_URL_QUERY = /https?:\/\/[^\s"'<>)\]]+\?[^\s"'<>)\]]+=[^\s"'<>)\]]+/i
const RE_NM_TOKEN = /[A-Za-z0-9_-]{24,}/g
const RE_NM_BENIGN_ID_PREFIX = /^(?:evt|price|prod|plink|req)_[A-Za-z0-9]{14,}$/
const RE_NM_REDACT_TAG = /\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{4,16})?\]/g
const RE_NM_KV_LINE = /((?:顧客|購入者|申込者|契約者|請求|注文|口座|名義|氏名|連絡先|アカウント|会員|(?:電話|携帯|個人|カード|暗証|社員|職員|学生|受験|保険証?|免許証?|旅券|パスポート)番号|パスワード|トークン|シークレット|\b(?:customer|account|billing|invoice|order|client|member|user_id|account_id|secret|token|key|pass)\b))([^\r\n:：=]{0,16})[:：=][ \t　]*([^\s\r\n]{2,})/gi
const RE_NM_BENIGN_KEY_SUFFIX = /(?:状態|状況|ステータス|金額|合計|小計|総額|料金|単価|件数|回数|人数|日時|日付|時刻|期間|期限|プラン|種別|区分|結果|有無|可否|設定|方法|チャネル|リンク|画面|一覧|処理|対応|連携|同期|通知|検証|確認|判定|変更|更新|作成|削除|登録|設定値|対象|範囲|詳細|内容|理由|原因|備考|メモ|履歴|ログ|エラー|ルール|ポリシー|フラグ|モード|コード|フォーマット|形式|バージョン|(?:^|[^A-Za-z0-9])(?:status|state|stage|amount|total|subtotal|price|fee|count|date|time|timestamp|period|plan|type|kind|result|mode|method|url|link|channel|list|summary|action|handler|flow|sync|check|validation|update|change|reason|cause|note|detail|details|error|errors|log|logs|rule|rules|policy|flag|flags|format|version|target|scope|history|event))$/i
const RE_NM_MASKED_VAL = /^(?:[*＊•●○×xXー\-]{3,}|<REDACTED>|<MASKED>|\[REDACTED\]|\[MASKED\]|[（(\[【]?(?:マスク済み?|非公開|非表示|省略|伏字|削除済み?|なし|無し|未設定|未登録|該当なし|不明|none|null|n\/a|redacted|masked|hidden|omitted|完了|正常|正常完了|成功|失敗|確認済み?|対応済み?|送信済み?|処理済み?|更新済み?|作成済み?|適用済み?|変更済み?|検証済み?|解決済み?|実装済み?|有効|無効|対象外|不要|未実施|保留|進行中|問題なし|異常なし|ok|true|false|yes|no|enabled|disabled|valid|invalid|passed|failed|completed|verified|resolved|done|active|inactive|pending|skipped|success)[）)\]】]?)$/i
const RE_NM_PREFIX_KEY = /(?:cache|primary|foreign|unique|composite|sort|partition|routing|sharding|idempotency|dedup|config|setting|header|field|column|property|object|json|query|meta|index|tag|label|tab|item|plugin|storage)[\s_-]+$/i
const RE_NM_PREFIX_PASS = /(?:test|tests|check|checks|lint|build|ci|verify|validation|audit|parity)[\s_-]+$/i
const RE_NM_PREFIX_ORDER = /(?:sort|sorting|execution|eval|evaluation|load|loading|byte|z|tab|display|render)[\s_-]+$/i
const RE_NM_PREFIX_CLIENT = /(?:http|https|api|rpc|grpc|rest|graphql|ws|websocket|mcp|db|redis|prisma|supabase|stripe|slack|github)[\s_-]+$/i
const RE_NM_DIGITS = /\d{3,6}(?:-\d{2,6}){1,3}|\d{8,19}/g
const RE_NM_DATE = /^(?:19|20)\d{2}(?:-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12]\d|3[01]))?|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))$/
const RE_NM_ADJ = /[A-Za-z0-9_.-]/

function hasStructuredKvNearMiss(rawText) {
  const tagged = String(rawText ?? '').replace(RE_NM_REDACT_TAG, '__OBG_REDACTED__')
  const stripped = stripBenignTokens(tagged)
  const kvText = stripped.replace(RE_NM_URL, ' ')
  const re = new RegExp(RE_NM_KV_LINE.source, 'gi')
  let m
  while ((m = re.exec(kvText)) !== null) {
    const kwLow = m[1].toLowerCase()
    if (kwLow === 'key' || kwLow === 'pass' || kwLow === 'order' || kwLow === 'client') {
      const before = kvText.slice(Math.max(0, m.index - 24), m.index)
      const nlIdx = Math.max(before.lastIndexOf('\n'), before.lastIndexOf('\r'))
      const linePrefix = nlIdx >= 0 ? before.slice(nlIdx + 1) : before
      if (kwLow === 'key' && RE_NM_PREFIX_KEY.test(linePrefix)) continue
      if (kwLow === 'pass' && RE_NM_PREFIX_PASS.test(linePrefix)) continue
      if (kwLow === 'order' && RE_NM_PREFIX_ORDER.test(linePrefix)) continue
      if (kwLow === 'client' && RE_NM_PREFIX_CLIENT.test(linePrefix)) continue
    }
    const cleanSuffix = m[2].replace(/[\s`*_'"~\])）]+$/u, '')
    if (RE_NM_BENIGN_KEY_SUFFIX.test(cleanSuffix)) continue
    const rawVal = m[3]
    if (rawVal.includes('__OBG_REDACTED__')) continue
    const cleanVal = rawVal.replace(/^[`*_'"~]+|[`*_'"~,.、。]+$/gu, '')
    if (cleanVal.length < 2 || RE_NM_MASKED_VAL.test(cleanVal)) continue
    return true
  }
  return false
}

function analyzeAlphaNumSegment(seg) {
  let upper = 0
  let lower = 0
  let digits = 0
  let proseLowerChars = 0
  let curLowerRun = 0
  const distinct = new Set()
  for (let i = 0; i < seg.length; i++) {
    const code = seg.charCodeAt(i)
    distinct.add(code)
    if (code >= 0x61 && code <= 0x7a) {
      lower++
      curLowerRun++
    } else {
      if (curLowerRun >= 3) proseLowerChars += curLowerRun
      curLowerRun = 0
      if (code >= 0x41 && code <= 0x5a) upper++
      else if (code >= 0x30 && code <= 0x39) digits++
    }
  }
  if (curLowerRun >= 3) proseLowerChars += curLowerRun
  const isCamelProse = proseLowerChars * 5 >= seg.length * 3
  return { upper, lower, digits, distinct, isCamelProse }
}

function isHighEntropyToken(tok) {
  if (RE_NM_BENIGN_ID_PREFIX.test(tok)) return false
  const segs = tok.split(/[-_]+/).filter(Boolean)
  const mixedSegs = []
  for (const seg of segs) {
    const st = analyzeAlphaNumSegment(seg)
    if (seg.length >= 20 && !st.isCamelProse && st.upper >= 2 && st.lower >= 2 && st.digits >= 2 && st.distinct.size >= 10) {
      return true
    }
    if (seg.length >= 4 && !st.isCamelProse && st.upper >= 1 && st.lower >= 1 && st.digits >= 1) {
      mixedSegs.push(seg)
    }
  }
  if (mixedSegs.length >= 2) {
    const combined = mixedSegs.join('')
    if (combined.length >= 22) {
      const distinct = new Set()
      for (let i = 0; i < combined.length; i++) distinct.add(combined.charCodeAt(i))
      if (distinct.size >= 10) return true
    }
  }
  return false
}

export function inspectNearMisses(rawText) {
  const cleaned = stripBenignTokens(String(rawText ?? ''))
  if (!cleaned) return []
  const signals = []

  // 1. Masked or allowed-domain email passed through
  if (new RegExp(RE_EMAIL.source, 'i').test(cleaned)) {
    signals.push('NM-MASKED-OR-ALLOWED-EMAIL')
  }

  // 2. URL containing query parameters
  if (RE_NM_URL_QUERY.test(cleaned)) {
    signals.push('NM-URL-QUERY-PARAM')
  }

  const noUrls = cleaned.replace(RE_NM_URL, ' ')

  // 3. High-entropy standalone token (>=24 chars, mixed case + digits, >=10 distinct ASCII)
  {
    const re = new RegExp(RE_NM_TOKEN.source, 'g')
    let m
    while ((m = re.exec(noUrls)) !== null) {
      if (isHighEntropyToken(m[0])) {
        signals.push('NM-HIGH-ENTROPY-TOKEN')
        break
      }
    }
  }

  // 4. Structured key-value line mentioning customer/account/billing/auth terms
  if (hasStructuredKvNearMiss(rawText)) {
    signals.push('NM-STRUCTURED-KV-LINE')
  }

  // 5. Standalone digit sequence (excluding YYYYMMDD, YYYY-MM-DD, and YYYY-MM calendar dates)
  {
    const re = new RegExp(RE_NM_DIGITS.source, 'g')
    let m
    while ((m = re.exec(noUrls)) !== null) {
      const val = m[0]
      if (RE_NM_DATE.test(val)) continue
      const start = m.index
      const end = start + val.length
      if (start > 0 && RE_NM_ADJ.test(noUrls[start - 1])) continue
      if (end < noUrls.length && RE_NM_ADJ.test(noUrls[end])) continue
      signals.push('NM-DIGIT-SEQUENCE')
      break
    }
  }

  return signals
}

export { DEFAULT_ALLOWED_EMAIL_DOMAINS, luhnValid, myNumberValid, shortHash }
