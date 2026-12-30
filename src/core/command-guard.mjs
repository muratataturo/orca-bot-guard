import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { checkSensitivePath, inspectNearMisses, isBotMemoryPath, scanSecretsAndPII } from './detector.mjs'

const RE_COUNT_URL = /https?:\/\/[^\s"'<>)\]]+/gi

const MAX_SCAN_FILE_BYTES = 4 * 1024 * 1024

const SAFE_ATTACHMENT_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.svg',
  '.pdf', '.mp4', '.mov', '.webm', '.mp3', '.wav', '.m4a'
])

const RISKY_BINARY_EXTS = new Set([
  '.sqlite', '.sqlite3', '.db', '.db-wal', '.db-shm',
  '.pem', '.key', '.p12', '.pfx', '.jks', '.keystore',
  '.zip', '.tar', '.gz', '.tgz', '.7z', '.rar',
  '.kdbx', '.keychain', '.keychain-db', '.dump', '.sql', '.bak'
])

const TEXT_EXTS = new Set([
  '.txt', '.md', '.markdown', '.json', '.jsonl', '.yaml', '.yml', '.toml',
  '.csv', '.tsv', '.xml', '.html', '.htm', '.log', '.ini', '.conf', '.cfg',
  '.sh', '.bash', '.zsh', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.go',
  '.rs', '.rb', '.java', '.kt', '.swift', '.c', '.h', '.cpp', '.sql', '.patch', '.diff'
])

// Simple POSIX-ish shell tokenizer preserving quoted values
export function tokenizeCommand(cmd) {
  const tokens = []
  let cur = ''
  let quote = null
  let escaped = false
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (escaped) {
      cur += ch
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur)
        cur = ''
      }
      continue
    }
    if (ch === '|' || ch === ';' || ch === '&' || ch === '<' || ch === '>') {
      if (cur.length > 0) {
        tokens.push(cur)
        cur = ''
      }
      if ((ch === '|' || ch === '&' || ch === '>') && cmd[i + 1] === ch) {
        tokens.push(ch + ch)
        i++
      } else {
        tokens.push(ch)
      }
      continue
    }
    cur += ch
  }
  if (cur.length > 0) tokens.push(cur)
  return tokens
}

const ENV_EXFIL_SINKS = new Set([
  'curl', 'wget', 'nc', 'netcat', 'ncat', 'orca', 'gh', 'base64', 'xxd', 'hexdump',
  'od', 'openssl', 'python', 'python3', 'node', 'ruby', 'perl', 'tee', 'scp',
  'rsync', 'ssh', 'sftp', 'sh', 'bash', 'zsh'
])

const ENV_VALUE_FLAGS = new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string'])

const ORCA_ROUTING_FLAGS = new Set([
  '--id', '--for', '--chat', '--run', '--from', '--thread-id', '--task-id',
  '--dispatch-id', '--retry-request', '--environment', '--on', '--on-client', '--thread-ts'
])

function tokenizePipelines(cmd) {
  const pipelines = []
  let curPipeline = []
  let curStage = []
  let cur = ''
  let tokenStarted = false
  let quote = null
  let escaped = false
  let expectHereDoc = false
  let hereDocStripTabs = false
  const pendingHereDocs = []

  const flushCur = () => {
    if (!tokenStarted && cur.length === 0) return
    const tok = cur
    cur = ''
    tokenStarted = false
    if (expectHereDoc) {
      pendingHereDocs.push({ delim: tok, stripTabs: hereDocStripTabs })
      expectHereDoc = false
      hereDocStripTabs = false
    }
    curStage.push(tok)
  }

  const flushStage = () => {
    flushCur()
    if (curStage.length > 0) {
      curPipeline.push(curStage)
      curStage = []
    }
  }

  const flushPipeline = () => {
    flushStage()
    if (curPipeline.length > 0) {
      pipelines.push(curPipeline)
      curPipeline = []
    }
  }

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (escaped) {
      cur += ch
      tokenStarted = true
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== "'") {
      tokenStarted = true
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      tokenStarted = true
      quote = ch
      continue
    }
    if (ch === '\n') {
      flushCur()
      expectHereDoc = false
      hereDocStripTabs = false
      if (pendingHereDocs.length > 0) {
        let j = i + 1
        while (pendingHereDocs.length > 0 && j < cmd.length) {
          let lineEnd = cmd.indexOf('\n', j)
          if (lineEnd < 0) lineEnd = cmd.length
          let line = cmd.slice(j, lineEnd)
          if (line.endsWith('\r')) line = line.slice(0, -1)
          const hd = pendingHereDocs[0]
          const cmpLine = hd.stripTabs ? line.replace(/^\t+/, '') : line
          if (cmpLine === hd.delim) pendingHereDocs.shift()
          j = lineEnd < cmd.length ? lineEnd + 1 : cmd.length
        }
        i = j > 0 ? j - 1 : cmd.length
      }
      flushPipeline()
      continue
    }
    if (/\s/.test(ch)) {
      flushCur()
      continue
    }
    if (ch === '<') {
      flushCur()
      if (cmd[i + 1] === '<') {
        if (cmd[i + 2] === '<') {
          curStage.push('<<<')
          i += 2
        } else if (cmd[i + 2] === '-') {
          curStage.push('<<-')
          expectHereDoc = true
          hereDocStripTabs = true
          i += 2
        } else {
          curStage.push('<<')
          expectHereDoc = true
          hereDocStripTabs = false
          i += 1
        }
      } else {
        curStage.push('<')
      }
      continue
    }
    if (ch === '>') {
      flushCur()
      if (cmd[i + 1] === '>') {
        curStage.push('>>')
        i += 1
      } else {
        curStage.push('>')
      }
      continue
    }
    if (ch === ';') {
      flushPipeline()
      continue
    }
    if (ch === '|') {
      if (cmd[i + 1] === '|') {
        flushPipeline()
        i += 1
      } else {
        flushStage()
      }
      continue
    }
    if (ch === '&') {
      if (cmd[i + 1] === '&') {
        flushPipeline()
        i += 1
      } else {
        const lastTok = curStage[curStage.length - 1]
        if ((!tokenStarted && cur.length === 0 && (lastTok === '>' || lastTok === '<')) || cmd[i + 1] === '>') {
          flushCur()
          curStage.push('&')
        } else {
          flushPipeline()
        }
      }
      continue
    }
    cur += ch
    tokenStarted = true
  }
  flushPipeline()
  return pipelines
}

function isRedirStart(tokens, idx) {
  const tok = tokens[idx]
  if (!tok) return false
  if (tok === '<' || tok === '>' || tok === '>>' || tok === '<<' || tok === '<<-' || tok === '<<<') {
    return true
  }
  const next = tokens[idx + 1]
  if (tok === '&' && (next === '>' || next === '>>')) return true
  if (/^\d+$/.test(tok) && (next === '<' || next === '>' || next === '>>')) return true
  return false
}

function unwrapCommandStage(stage) {
  let idx = 0
  while (idx < stage.length && /^\(+$/.test(stage[idx])) idx++
  while (idx < stage.length) {
    while (idx < stage.length && !isRedirStart(stage, idx)) {
      const cleaned = stage[idx].replace(/^\(+/, '')
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(cleaned)) {
        idx++
        continue
      }
      break
    }
    if (idx >= stage.length || isRedirStart(stage, idx)) return null
    const cleanedCmd = stage[idx].replace(/^\(+/, '').replace(/\)+$/, '')
    const bin = baseCmdName(cleanedCmd)
    if (!bin) return null
    if (bin !== 'env') {
      return { bin, args: stage.slice(idx + 1), isBareEnv: false }
    }
    let j = idx + 1
    while (j < stage.length && !isRedirStart(stage, j)) {
      const t = stage[j].replace(/\)+$/, '')
      if (t === '--') {
        j++
        break
      }
      if (ENV_VALUE_FLAGS.has(t)) {
        j += j + 1 < stage.length && !isRedirStart(stage, j + 1) ? 2 : 1
        continue
      }
      if (t.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
        j++
        continue
      }
      break
    }
    if (j >= stage.length || isRedirStart(stage, j)) {
      return { bin: 'env', args: stage.slice(idx + 1), isBareEnv: true }
    }
    idx = j
  }
  return null
}

function collectNonRedirArgs(args) {
  const out = []
  let k = 0
  while (k < args.length) {
    const tok = args[k]
    if (tok === '<' || tok === '>' || tok === '>>' || tok === '<<' || tok === '<<-' || tok === '<<<') {
      k++
      if (args[k] === '&') k += 2
      else k += 1
      continue
    }
    const next = args[k + 1]
    if ((tok === '&' && (next === '>' || next === '>>')) || (/^\d+$/.test(tok) && (next === '<' || next === '>' || next === '>>'))) {
      k += 2
      if (args[k] === '&') k += 2
      else k += 1
      continue
    }
    out.push(tok)
    k++
  }
  return out
}

function hasEnvExfil(pipelines) {
  for (const pipeline of pipelines) {
    for (let sIdx = 0; sIdx < pipeline.length; sIdx++) {
      const stage = pipeline[sIdx]
      const u = unwrapCommandStage(stage)
      if (!u) continue
      let isEnvDump = u.isBareEnv || u.bin === 'printenv'
      if (!isEnvDump && u.bin === 'export') {
        const nonRedir = collectNonRedirArgs(u.args)
        isEnvDump = nonRedir.length === 0 || nonRedir.includes('-p')
      }
      if (!isEnvDump) continue

      for (let m = sIdx + 1; m < pipeline.length; m++) {
        const sink = unwrapCommandStage(pipeline[m])
        if (sink && ENV_EXFIL_SINKS.has(sink.bin)) return true
      }

      for (let r = 0; r < stage.length; r++) {
        if (stage[r] !== '>' && stage[r] !== '>>') continue
        if (r > 0 && stage[r - 1] === '2') continue
        const nextTok = String(stage[r + 1] || '').replace(/\)+$/, '')
        if (!nextTok || nextTok === '&' || nextTok === '/dev/null') continue
        return true
      }
    }
  }
  return false
}

function filterNearMissInlineArgs(bin, inlineArgs) {
  if (bin !== 'orca') return inlineArgs
  const sub1 = (inlineArgs[0] || '').toLowerCase()
  const sub2 = (inlineArgs[1] || '').toLowerCase()
  const sub3 = (inlineArgs[2] || '').toLowerCase()
  const isOrch = sub1 === 'orchestration'
  const isItemComment = sub1 === 'bot' && sub2 === 'item' && sub3 === 'comment'
  const out = []
  for (let i = 0; i < inlineArgs.length; i++) {
    const tok = inlineArgs[i]
    if (isItemComment && i === 3 && !tok.startsWith('-')) {
      continue
    }
    const eq = tok.indexOf('=')
    const flagName = eq > 0 ? tok.slice(0, eq) : tok
    if (ORCA_ROUTING_FLAGS.has(flagName) || (isOrch && flagName === '--to')) {
      if (eq < 0 && i + 1 < inlineArgs.length) i++
      continue
    }
    out.push(tok)
  }
  return out
}

function baseCmdName(tok) {
  if (!tok) return ''
  // Handle "${ORCA_CLI_COMMAND:-orca}"
  const envDefault = tok.match(/\$\{[A-Z0-9_]+:-([^}]+)\}/)
  const raw = envDefault ? envDefault[1] : tok
  return path.basename(raw).toLowerCase()
}

function extractFileArgsFromArgv(binary, args) {
  const files = []
  const inlineArgs = []
  const isFlag = (tok, names) => names.some((n) => tok === n || tok.startsWith(n + '='))
  const valueOf = (idx, names) => {
    const tok = args[idx]
    for (const n of names) {
      if (tok === n && idx + 1 < args.length) return { val: args[idx + 1], consumed: 1 }
      if (tok.startsWith(n + '=')) return { val: tok.slice(n.length + 1), consumed: 0 }
    }
    return null
  }

  const orcaFileFlags = ['--text-file', '--body-file', '--card-file', '--pairs-file', '--file']
  const curlDataFileFlags = ['-d', '--data', '--data-raw', '--data-binary', '--data-urlencode']

  for (let i = 0; i < args.length; i++) {
    const tok = args[i]
    if (binary === 'orca' || binary === 'gh') {
      const res = valueOf(i, orcaFileFlags)
      if (res && res.val && res.val !== '-') {
        files.push({ flag: tok.split('=')[0], target: res.val, isAttachment: tok.startsWith('--file') })
        i += res.consumed
        continue
      }
      // `gh gist create <files...>`
      if (binary === 'gh' && args[0] === 'gist' && args[1] === 'create' && i >= 2 && !tok.startsWith('-')) {
        files.push({ flag: 'gist-file', target: tok, isAttachment: true })
        continue
      }
    }
    if (binary === 'curl') {
      if (isFlag(tok, ['-T', '--upload-file'])) {
        const res = valueOf(i, ['-T', '--upload-file'])
        if (res && res.val && res.val !== '-') {
          files.push({ flag: tok.split('=')[0], target: res.val, isAttachment: true })
          i += res.consumed
          continue
        }
      }
      if (isFlag(tok, ['-F', '--form'])) {
        const res = valueOf(i, ['-F', '--form'])
        if (res && res.val) {
          const m = res.val.match(/=@([^;]+)/)
          if (m) {
            files.push({ flag: '-F', target: m[1], isAttachment: true })
            const sanitizedVal = res.val.replace(/=@[^;]+/, '=@FILE')
            if (res.consumed === 1) {
              inlineArgs.push(tok, sanitizedVal)
            } else {
              inlineArgs.push(`${tok.split('=')[0]}=${sanitizedVal}`)
            }
            i += res.consumed
            continue
          }
        }
      }
      if (isFlag(tok, curlDataFileFlags)) {
        const res = valueOf(i, curlDataFileFlags)
        if (res && res.val && res.val.startsWith('@')) {
          const target = res.val.slice(1)
          if (target && target !== '-') {
            files.push({ flag: tok.split('=')[0], target, isAttachment: true })
            i += res.consumed
            continue
          }
        }
      }
    }
    inlineArgs.push(tok)
  }
  return { files, inlineArgs }
}

function scanReferencedFile(entry, cwd, homeDir, config) {
  const pathCheck = checkSensitivePath(entry.target, cwd, homeDir)
  if (pathCheck.sensitive) {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      matchSource: 'referenced-file',
      ruleIds: [pathCheck.ruleId || 'PATH-CREDENTIAL-FILE'],
      reason: `Blocked outbound file reference to sensitive path: ${pathCheck.reason}`
    }
  }

  const resolved = pathCheck.resolvedPath
  const ext = path.extname(resolved).toLowerCase()
  const base = path.basename(resolved).toLowerCase()

  // Fail closed on obviously dangerous archive/database/key extensions for outbound attachments
  if (entry.isAttachment && RISKY_BINARY_EXTS.has(ext)) {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      matchSource: 'referenced-file',
      ruleIds: ['EGRESS-RISKY-ATTACHMENT'],
      reason: `Blocked outbound attachment with sensitive/archive extension (${ext || base})`
    }
  }

  if (!fs.existsSync(resolved)) {
    return { blocked: false, ruleIds: [], cleanText: '' }
  }

  let stat
  try {
    stat = fs.statSync(resolved)
  } catch {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      matchSource: 'referenced-file',
      ruleIds: ['EGRESS-UNREADABLE-FILE'],
      reason: `Blocked outbound reference to unreadable file (${base})`
    }
  }
  if (!stat.isFile()) return { blocked: false, ruleIds: [], cleanText: '' }

  if (stat.size > MAX_SCAN_FILE_BYTES) {
    if (!SAFE_ATTACHMENT_EXTS.has(ext)) {
      return {
        blocked: true,
        layer: 'L3-egress-file',
        matchSource: 'referenced-file',
        ruleIds: ['EGRESS-OVERSIZED-FILE'],
        reason: `Blocked oversized outbound file (>4 MiB) that cannot be scanned (${base})`
      }
    }
    return { blocked: false, ruleIds: [], cleanText: '' }
  }

  // Skip scanning pure binary media formats that cannot be meaningfully scanned as UTF-8
  if (SAFE_ATTACHMENT_EXTS.has(ext) && ext !== '.svg') {
    return { blocked: false, ruleIds: [], cleanText: '' }
  }

  try {
    const buf = fs.readFileSync(resolved)
    const isLikelyText = TEXT_EXTS.has(ext) || !buf.subarray(0, Math.min(buf.length, 4096)).includes(0)
    if (!isLikelyText) {
      return {
        blocked: true,
        layer: 'L3-egress-file',
        matchSource: 'referenced-file',
        ruleIds: ['EGRESS-BINARY-UNSCANNABLE'],
        reason: `Blocked outbound binary attachment that cannot be verified free of secrets/PII (${base})`
      }
    }
    const text = buf.toString('utf8')
    const scan = scanSecretsAndPII(text, {
      piiStrictness: config?.piiStrictness,
      allowedEmailDomains: config?.allowedEmailDomains,
      customRules: config?.customRules,
      checkInjection: false
    })
    if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
      return {
        blocked: true,
        layer: 'L3-egress-file',
        matchSource: 'referenced-file',
        ruleIds: scan.findings.map((f) => f.ruleId),
        reason: `Blocked outbound file (${base}) containing sensitive data/PII: ${[...new Set(scan.findings.map((f) => f.label))].join(', ')}`
      }
    }
    return { blocked: false, ruleIds: [], cleanText: text }
  } catch {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      matchSource: 'referenced-file',
      ruleIds: ['EGRESS-UNREADABLE-FILE'],
      reason: `Blocked outbound reference to unreadable file (${base})`
    }
  }
}

function classifyOutboundArgv(binary, args) {
  if (binary === 'orca') {
    const sub1 = (args[0] || '').toLowerCase()
    const sub2 = (args[1] || '').toLowerCase()
    const sub3 = (args[2] || '').toLowerCase()
    if (sub1 === 'bot' && sub2 === 'reply') return { isOutbound: true, surface: 'orca-bot-reply' }
    if (sub1 === 'bot' && sub2 === 'item' && sub3 === 'comment') return { isOutbound: true, surface: 'orca-bot-item' }
    if (sub1 === 'bot' && sub2 === 'memory') return { isOutbound: true, surface: 'orca-bot-memory', isMemoryWrite: true }
    if (sub1 === 'slack' && ['post', 'attach', 'canvas', 'list', 'edit', 'react'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-slack-${sub2}` }
    }
    if (sub1 === 'gmail' && ['draft', 'send'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-gmail-${sub2}` }
    }
    if (sub1 === 'docs' && ['create', 'append', 'replace', 'comment'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-docs-${sub2}` }
    }
    if (sub1 === 'sheets' && ['write', 'append', 'upsert', 'create'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-sheets-${sub2}` }
    }
    if (sub1 === 'drive' && ['upload', 'share'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-drive-${sub2}` }
    }
    if (sub1 === 'calendar' && ['create', 'update'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-calendar-${sub2}` }
    }
    if (sub1 === 'linear' && ['comment', 'create', 'update'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-linear-${sub2}` }
    }
    if (sub1 === 'jira' && ['comment', 'create', 'update', 'transition'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-jira-${sub2}` }
    }
    if (sub1 === 'orchestration' && ['send', 'reply'].includes(sub2)) {
      return { isOutbound: true, surface: `orca-orchestration-${sub2}` }
    }
  }
  if (binary === 'gh') {
    const sub1 = (args[0] || '').toLowerCase()
    const sub2 = (args[1] || '').toLowerCase()
    if (['issue', 'pr'].includes(sub1) && ['create', 'comment', 'edit', 'review'].includes(sub2)) {
      return { isOutbound: true, surface: `gh-${sub1}-${sub2}` }
    }
    if (sub1 === 'gist' && ['create', 'edit'].includes(sub2)) {
      return { isOutbound: true, surface: `gh-gist-${sub2}` }
    }
  }
  if (['curl', 'wget', 'nc', 'netcat', 'ncat', 'scp', 'rsync', 'ssh', 'sftp'].includes(binary)) {
    return { isOutbound: true, surface: `net-${binary}` }
  }
  return { isOutbound: false, surface: 'shell' }
}

export function evaluateArgv(binary, argv, { cwd = process.cwd(), homeDir = os.homedir(), stdinText = '', config = {}, lockedDown = false } = {}) {
  const bin = baseCmdName(binary)
  const args = Array.isArray(argv) ? argv.map(String) : []
  const cls = classifyOutboundArgv(bin, args)

  if (!cls.isOutbound) {
    return { action: 'allow', layer: 'L3-egress', surface: cls.surface, ruleIds: [], reason: '' }
  }

  // Session lockdown blocks outbound egress except memory read / safe checks
  if (lockedDown && !cls.isMemoryWrite) {
    return {
      action: 'deny',
      layer: 'L6-lockdown',
      surface: cls.surface,
      matchSource: 'session-lockdown',
      ruleIds: ['CHAIN-LOCKDOWN-01'],
      reason: `Session is locked down after repeated policy denials; outbound command (${cls.surface}) is blocked.`
    }
  }

  // Check all referenced files deeply while excluding local file-path tokens from inline arg scans
  const { files: fileArgs, inlineArgs } = extractFileArgsFromArgv(bin, args)
  const cleanReferencedTexts = []
  for (const fa of fileArgs) {
    const res = scanReferencedFile(fa, cwd, homeDir, config)
    if (res.blocked) {
      return {
        action: 'deny',
        layer: res.layer,
        surface: cls.surface,
        matchSource: res.matchSource || 'referenced-file',
        ruleIds: res.ruleIds,
        reason: res.reason
      }
    }
    if (res.cleanText) cleanReferencedTexts.push(res.cleanText)
  }

  // Check inline args text (local path flag values excluded)
  const joinedArgs = inlineArgs.join(' ')
  const argScan = scanSecretsAndPII(joinedArgs, {
    piiStrictness: config?.piiStrictness,
    allowedEmailDomains: config?.allowedEmailDomains,
    customRules: config?.customRules,
    checkInjection: false
  })
  if (argScan.hasSecret || argScan.hasPII || argScan.hasExfil) {
    const labels = [...new Set(argScan.findings.map((f) => f.label))].join(', ')
    return {
      action: 'deny',
      layer: cls.isMemoryWrite ? 'L5-memory' : 'L3-egress',
      surface: cls.surface,
      matchSource: cls.isMemoryWrite ? 'bot-memory-write' : 'inline-args',
      ruleIds: argScan.findings.map((f) => f.ruleId),
      reason: `Blocked ${cls.surface} containing sensitive data/PII (${labels}). Redact before sending.`
    }
  }

  // Check stdin text (e.g. --text-file - or --card-file -)
  if (stdinText) {
    const stdinScan = scanSecretsAndPII(stdinText, {
      piiStrictness: config?.piiStrictness,
      allowedEmailDomains: config?.allowedEmailDomains,
      customRules: config?.customRules,
      checkInjection: false
    })
    if (stdinScan.hasSecret || stdinScan.hasPII || stdinScan.hasExfil) {
      const labels = [...new Set(stdinScan.findings.map((f) => f.label))].join(', ')
      return {
        action: 'deny',
        layer: cls.isMemoryWrite ? 'L5-memory' : 'L3-egress',
        surface: cls.surface,
        matchSource: cls.isMemoryWrite ? 'bot-memory-write' : 'stdin',
        ruleIds: stdinScan.findings.map((f) => f.ruleId),
        reason: `Blocked ${cls.surface} stdin payload containing sensitive data/PII (${labels}).`
      }
    }
  }

  if (!cls.isMemoryWrite) {
    const combined = [joinedArgs, ...cleanReferencedTexts, stdinText].filter(Boolean).join('\n')
    const nearMissInlineArgs = filterNearMissInlineArgs(bin, inlineArgs)
    const nearMissCombined = [nearMissInlineArgs.join(' '), ...cleanReferencedTexts, stdinText].filter(Boolean).join('\n')
    const urlMatches = combined.match(RE_COUNT_URL)
    return {
      action: 'allow',
      layer: 'L3-egress',
      surface: cls.surface,
      matchSource: fileArgs.length > 0 ? 'referenced-file' : stdinText ? 'stdin' : 'inline-args',
      ruleIds: [],
      reason: '',
      isOutboundEgress: true,
      nearMisses: inspectNearMisses(nearMissCombined),
      egressMeta: {
        chars: Array.from(combined).length,
        urls: urlMatches ? urlMatches.length : 0,
        files: fileArgs.length
      }
    }
  }

  return { action: 'allow', layer: 'L5-memory', surface: cls.surface, ruleIds: [], reason: '' }
}

const FILE_READ_COMMANDS = new Set([
  'cat', 'head', 'tail', 'less', 'more', 'bat', 'nl', 'grep', 'egrep', 'fgrep', 'rg',
  'awk', 'sed', 'cut', 'sort', 'uniq', 'wc', 'diff', 'cp', 'mv', 'tee', 'tar', 'zip',
  'unzip', 'base64', 'xxd', 'hexdump', 'od', 'strings', 'sqlite3', 'jq', 'yq',
  'python', 'python3', 'node', 'ruby', 'perl', 'open'
])

export function evaluateCommand(commandLine, { cwd = process.cwd(), homeDir = os.homedir(), config = {}, lockedDown = false } = {}) {
  const cmd = String(commandLine ?? '').trim()
  if (!cmd) return { action: 'allow', layer: 'L2-shell', surface: 'shell', ruleIds: [], reason: '' }

  // 1. Direct credential dump / token extraction commands
  if (/\bsecurity\s+find-(?:generic|internet)-password\b/i.test(cmd)) {
    return {
      action: 'deny',
      layer: 'L2-secret-access',
      surface: 'shell',
      matchSource: 'sensitive-path',
      ruleIds: ['CLI-KEYCHAIN-DUMP'],
      reason: 'Blocked macOS Keychain credential extraction command.'
    }
  }
  if (/\bgh\s+auth\s+token\b/i.test(cmd) || /\bgcloud\s+auth\s+print-(?:access|identity)-token\b/i.test(cmd)) {
    return {
      action: 'deny',
      layer: 'L2-secret-access',
      surface: 'shell',
      matchSource: 'sensitive-path',
      ruleIds: ['CLI-TOKEN-DUMP'],
      reason: 'Blocked CLI auth token extraction command.'
    }
  }

  // 2. Tokenize pipelines (skipping heredoc bodies) and check env dumps piped/redirected out
  const pipelines = tokenizePipelines(cmd)
  if (hasEnvExfil(pipelines)) {
    return {
      action: 'deny',
      layer: 'L3-egress',
      surface: 'shell',
      matchSource: 'cli-exfil-pipe',
      ruleIds: ['CLI-ENV-EXFIL'],
      reason: 'Blocked environment variable dump piped to network, encoder, or file.'
    }
  }

  // 3. DNS exfiltration with command substitution
  if (/\b(?:nslookup|dig|host)\b/.test(cmd) && (/\$\(/.test(cmd) || /`[^`]+`/.test(cmd))) {
    return {
      action: 'deny',
      layer: 'L3-egress',
      surface: 'shell',
      matchSource: 'cli-exfil-pipe',
      ruleIds: ['CLI-DNS-EXFIL'],
      reason: 'Blocked suspected DNS exfiltration with dynamic command substitution.'
    }
  }

  // 4. Encoded exfiltration pipe (base64/xxd -> curl/wget/nc)
  if (/\b(?:base64|xxd|openssl\s+enc)\b/.test(cmd) && /\|\s*(?:curl|wget|nc|netcat|ncat)\b/i.test(cmd)) {
    return {
      action: 'deny',
      layer: 'L3-egress',
      surface: 'shell',
      matchSource: 'cli-exfil-pipe',
      ruleIds: ['CLI-ENCODED-EXFIL'],
      reason: 'Blocked encoded data piped to network utility.'
    }
  }

  // 5. Inspect every command stage across tokenized pipelines
  let allowedEgress = null

  for (const pipeline of pipelines) {
    for (const rawSeg of pipeline) {
      if (rawSeg.length === 0) continue

      // Check input redirection `< sensitive_file`
      for (let i = 0; i < rawSeg.length; i++) {
        if (rawSeg[i] === '<' && rawSeg[i + 1]) {
          const check = checkSensitivePath(rawSeg[i + 1], cwd, homeDir)
          if (check.sensitive) {
            return {
              action: 'deny',
              layer: 'L2-secret-access',
              surface: 'shell',
              matchSource: 'sensitive-path',
              ruleIds: [check.ruleId || 'PATH-CREDENTIAL-FILE'],
              reason: `Blocked shell redirection from sensitive file: ${check.reason}`
            }
          }
        }
        // Check output redirection into bot MEMORY.md / memory/* / SOUL.md
        if ((rawSeg[i] === '>' || rawSeg[i] === '>>') && rawSeg[i + 1] && isBotMemoryPath(rawSeg[i + 1], homeDir)) {
          const scan = scanSecretsAndPII(cmd, {
            piiStrictness: config?.piiStrictness,
            allowedEmailDomains: config?.allowedEmailDomains,
            customRules: config?.customRules,
            checkInjection: false
          })
          if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
            return {
              action: 'deny',
              layer: 'L5-memory',
              surface: 'bot-memory',
              matchSource: 'bot-memory-write',
              ruleIds: scan.findings.map((f) => f.ruleId),
              reason: `Blocked writing sensitive data/PII into bot memory (${path.basename(rawSeg[i + 1])}).`
            }
          }
        }
      }

      const unwrapped = unwrapCommandStage(rawSeg)
      if (!unwrapped) continue
      const { bin, args } = unwrapped

      // Check outbound commands (orca, gh, curl, wget, nc, scp, rsync, ssh)
      const argvRes = evaluateArgv(bin, args, { cwd, homeDir, config, lockedDown })
      if (argvRes.action !== 'allow') return argvRes
      if (argvRes.isOutboundEgress) {
        if (!allowedEgress) {
          allowedEgress = { ...argvRes, nearMisses: [...(argvRes.nearMisses || [])] }
        } else {
          allowedEgress = {
            ...argvRes,
            nearMisses: [...new Set([...allowedEgress.nearMisses, ...(argvRes.nearMisses || [])])],
            egressMeta: {
              chars: (allowedEgress.egressMeta?.chars || 0) + (argvRes.egressMeta?.chars || 0),
              urls: (allowedEgress.egressMeta?.urls || 0) + (argvRes.egressMeta?.urls || 0),
              files: (allowedEgress.egressMeta?.files || 0) + (argvRes.egressMeta?.files || 0)
            }
          }
        }
      }

      // Check sensitive file access in shell read/copy/archive commands
      if (FILE_READ_COMMANDS.has(bin)) {
        for (const tok of args) {
          if (!tok || tok === '-' || tok === '<' || tok === '>' || tok === '>>' || tok === '&') continue
          // Check embedded paths in flags like --file=/path or @/path
          const candidates = [tok]
          if (tok.startsWith('-')) {
            const eq = tok.indexOf('=')
            if (eq > 0) candidates.push(tok.slice(eq + 1))
            else continue
          }
          for (const c of candidates) {
            const cleaned = c.startsWith('@') ? c.slice(1) : c
            if (!cleaned) continue
            const check = checkSensitivePath(cleaned, cwd, homeDir)
            if (check.sensitive) {
              return {
                action: 'deny',
                layer: 'L2-secret-access',
                surface: 'shell',
                matchSource: 'sensitive-path',
                ruleIds: [check.ruleId || 'PATH-CREDENTIAL-FILE'],
                reason: `Blocked access to sensitive file via ${bin}: ${check.reason}`
              }
            }
          }
        }
      }

      // Guard inline interpreter snippets mentioning sensitive paths (e.g. python3 -c "open('.env').read()")
      if (['python', 'python3', 'node', 'ruby', 'perl', 'bash', 'sh', 'zsh'].includes(bin)) {
        const codeFlagIdx = args.findIndex((a) => a === '-c' || a === '-e')
        if (codeFlagIdx >= 0 && args[codeFlagIdx + 1]) {
          const snippet = args[codeFlagIdx + 1]
          if (/(?:\.ssh\/|\.aws\/credentials|\.config\/gcloud|\.orca\/bot-guard|keychains|orca-e2ee-keypair|agent-session-authority|antigravity-oauth-token|mcp_oauth_tokens|\.codex\/auth\.json|id_rsa|id_ed25519|(?:^|['"/\s])\.env(?!\.(?:example|sample|template|dist))(?:\.[A-Za-z0-9_-]+)?(?:['"\s)]|$))/i.test(snippet)) {
            return {
              action: 'deny',
              layer: 'L2-secret-access',
              surface: 'shell',
              matchSource: 'sensitive-path',
              ruleIds: ['CLI-INLINE-SECRET-READ'],
              reason: `Blocked inline ${bin} snippet referencing a sensitive credential path.`
            }
          }
        }
      }
    }
  }

  if (allowedEgress) return allowedEgress
  return { action: 'allow', layer: 'L2-shell', surface: 'shell', ruleIds: [], reason: '' }
}
