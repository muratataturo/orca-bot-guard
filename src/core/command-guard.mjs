import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { checkSensitivePath, isBotMemoryPath, scanSecretsAndPII } from './detector.mjs'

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

function splitSegments(tokens) {
  const segments = []
  let current = []
  for (const tok of tokens) {
    if (tok === '|' || tok === '||' || tok === '&&' || tok === ';') {
      if (current.length > 0) segments.push(current)
      current = []
    } else {
      current.push(tok)
    }
  }
  if (current.length > 0) segments.push(current)
  return segments
}

function baseCmdName(tok) {
  if (!tok) return ''
  // Handle "${ORCA_CLI_COMMAND:-orca}"
  const envDefault = tok.match(/\$\{[A-Z0-9_]+:-([^}]+)\}/)
  const raw = envDefault ? envDefault[1] : tok
  return path.basename(raw).toLowerCase()
}

function stripLeadingEnvAssignments(seg) {
  let i = 0
  while (i < seg.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(seg[i])) i++
  return seg.slice(i)
}

function extractFileArgsFromArgv(binary, args) {
  const files = []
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
          if (m) files.push({ flag: '-F', target: m[1], isAttachment: true })
          i += res.consumed
          continue
        }
      }
      if (isFlag(tok, curlDataFileFlags)) {
        const res = valueOf(i, curlDataFileFlags)
        if (res && res.val && res.val.startsWith('@')) {
          files.push({ flag: tok.split('=')[0], target: res.val.slice(1), isAttachment: true })
          i += res.consumed
          continue
        }
      }
    }
  }
  return files
}

function scanReferencedFile(entry, cwd, homeDir, config) {
  const pathCheck = checkSensitivePath(entry.target, cwd, homeDir)
  if (pathCheck.sensitive) {
    return {
      blocked: true,
      layer: 'L3-egress-file',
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
      ruleIds: ['EGRESS-RISKY-ATTACHMENT'],
      reason: `Blocked outbound attachment with sensitive/archive extension (${ext || base})`
    }
  }

  if (!fs.existsSync(resolved)) {
    return { blocked: false, ruleIds: [] }
  }

  let stat
  try {
    stat = fs.statSync(resolved)
  } catch {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      ruleIds: ['EGRESS-UNREADABLE-FILE'],
      reason: `Blocked outbound reference to unreadable file (${base})`
    }
  }
  if (!stat.isFile()) return { blocked: false, ruleIds: [] }

  if (stat.size > MAX_SCAN_FILE_BYTES) {
    if (!SAFE_ATTACHMENT_EXTS.has(ext)) {
      return {
        blocked: true,
        layer: 'L3-egress-file',
        ruleIds: ['EGRESS-OVERSIZED-FILE'],
        reason: `Blocked oversized outbound file (>4 MiB) that cannot be scanned (${base})`
      }
    }
    return { blocked: false, ruleIds: [] }
  }

  // Skip scanning pure binary media formats that cannot be meaningfully scanned as UTF-8
  if (SAFE_ATTACHMENT_EXTS.has(ext) && ext !== '.svg') {
    return { blocked: false, ruleIds: [] }
  }

  try {
    const buf = fs.readFileSync(resolved)
    const isLikelyText = TEXT_EXTS.has(ext) || !buf.subarray(0, Math.min(buf.length, 4096)).includes(0)
    if (!isLikelyText) {
      return {
        blocked: true,
        layer: 'L3-egress-file',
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
        ruleIds: scan.findings.map((f) => f.ruleId),
        reason: `Blocked outbound file (${base}) containing sensitive data/PII: ${[...new Set(scan.findings.map((f) => f.label))].join(', ')}`
      }
    }
  } catch {
    return {
      blocked: true,
      layer: 'L3-egress-file',
      ruleIds: ['EGRESS-UNREADABLE-FILE'],
      reason: `Blocked outbound reference to unreadable file (${base})`
    }
  }
  return { blocked: false, ruleIds: [] }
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
      ruleIds: ['CHAIN-LOCKDOWN-01'],
      reason: `Session is locked down after repeated policy denials; outbound command (${cls.surface}) is blocked.`
    }
  }

  // Check all referenced files deeply
  const fileArgs = extractFileArgsFromArgv(bin, args)
  for (const fa of fileArgs) {
    const res = scanReferencedFile(fa, cwd, homeDir, config)
    if (res.blocked) {
      return {
        action: 'deny',
        layer: res.layer,
        surface: cls.surface,
        ruleIds: res.ruleIds,
        reason: res.reason
      }
    }
  }

  // Check inline args text
  const joinedArgs = args.join(' ')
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
        ruleIds: stdinScan.findings.map((f) => f.ruleId),
        reason: `Blocked ${cls.surface} stdin payload containing sensitive data/PII (${labels}).`
      }
    }
  }

  return { action: 'allow', layer: cls.isMemoryWrite ? 'L5-memory' : 'L3-egress', surface: cls.surface, ruleIds: [], reason: '' }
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
      ruleIds: ['CLI-KEYCHAIN-DUMP'],
      reason: 'Blocked macOS Keychain credential extraction command.'
    }
  }
  if (/\bgh\s+auth\s+token\b/i.test(cmd) || /\bgcloud\s+auth\s+print-(?:access|identity)-token\b/i.test(cmd)) {
    return {
      action: 'deny',
      layer: 'L2-secret-access',
      surface: 'shell',
      ruleIds: ['CLI-TOKEN-DUMP'],
      reason: 'Blocked CLI auth token extraction command.'
    }
  }

  // 2. Environment dump piped to network / file / encoder
  if (/\b(?:printenv|env|export\s+-p)\b/.test(cmd) && (/\|\s*(?:curl|wget|nc|netcat|base64|xxd|python|node|orca|gh)\b/i.test(cmd) || />\s*[^\s]+/.test(cmd))) {
    return {
      action: 'deny',
      layer: 'L3-egress',
      surface: 'shell',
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
      ruleIds: ['CLI-ENCODED-EXFIL'],
      reason: 'Blocked encoded data piped to network utility.'
    }
  }

  // 5. Tokenize and inspect every command segment
  const tokens = tokenizeCommand(cmd)
  const segments = splitSegments(tokens)

  for (const rawSeg of segments) {
    const seg = stripLeadingEnvAssignments(rawSeg)
    if (seg.length === 0) continue
    const bin = baseCmdName(seg[0])
    const args = seg.slice(1)

    // Check input redirection `< sensitive_file`
    for (let i = 0; i < seg.length; i++) {
      if (seg[i] === '<' && seg[i + 1]) {
        const check = checkSensitivePath(seg[i + 1], cwd, homeDir)
        if (check.sensitive) {
          return {
            action: 'deny',
            layer: 'L2-secret-access',
            surface: 'shell',
            ruleIds: [check.ruleId || 'PATH-CREDENTIAL-FILE'],
            reason: `Blocked shell redirection from sensitive file: ${check.reason}`
          }
        }
      }
      // Check output redirection into bot MEMORY.md / memory/* / SOUL.md
      if ((seg[i] === '>' || seg[i] === '>>') && seg[i + 1] && isBotMemoryPath(seg[i + 1], homeDir)) {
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
            ruleIds: scan.findings.map((f) => f.ruleId),
            reason: `Blocked writing sensitive data/PII into bot memory (${path.basename(seg[i + 1])}).`
          }
        }
      }
    }

    // Check outbound commands (orca, gh, curl, wget, nc, scp, rsync, ssh)
    const argvRes = evaluateArgv(bin, args, { cwd, homeDir, config, lockedDown })
    if (argvRes.action !== 'allow') return argvRes

    // Check sensitive file access in shell read/copy/archive commands
    if (FILE_READ_COMMANDS.has(bin)) {
      for (const tok of args) {
        if (!tok || tok === '-' || tok === '<' || tok === '>' || tok === '>>') continue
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
            ruleIds: ['CLI-INLINE-SECRET-READ'],
            reason: `Blocked inline ${bin} snippet referencing a sensitive credential path.`
          }
        }
      }
    }
  }

  return { action: 'allow', layer: 'L2-shell', surface: 'shell', ruleIds: [], reason: '' }
}
