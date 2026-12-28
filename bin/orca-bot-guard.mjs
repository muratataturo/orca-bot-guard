#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { evaluateArgv, evaluateCommand } from '../src/core/command-guard.mjs'
import { checkSensitivePath, inspectNearMisses, isBotMemoryPath, scanSecretsAndPII } from '../src/core/detector.mjs'
import { loadPolicyStore, resolveEffectivePolicy } from '../src/core/policy.mjs'
import {
  getHostSummary,
  provisionBotFolder,
  resolveBotContext,
  syncHostEnvironment,
  uninstallGlobalHooks,
  uninstallHostIntegration
} from '../src/core/provisioner.mjs'
import {
  appendAudit,
  clearAllLockdowns,
  computeGuardInsights,
  getHomeDir,
  loadConfig,
  loadSessionState,
  updateSessionState,
  verifyAuditFile
} from '../src/core/state-audit.mjs'
import { extractFinalAssistantMessage } from '../src/core/transcript.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '..')
const MAX_STDIN_BYTES = 8 * 1024 * 1024

const POLICY_REMINDER =
  '[Orca Bot Guard Active] Never read or expose secrets (.env, *.pem, *.key, SSH/AWS/GCP creds, OAuth tokens, Keychain). Never send raw PII (email, phone, postal/address, credit card, MyNumber, bank account) or secrets in Slack/Gmail/GitHub/Linear/Drive/Docs/Sheets/final replies or MEMORY.md. Redact with [REDACTED:CATEGORY] or respond NO_REPLY.'

function readStdin(maxBytes = MAX_STDIN_BYTES) {
  return new Promise((resolve) => {
    const chunks = []
    let total = 0
    process.stdin.on('data', (chunk) => {
      total += chunk.length
      if (total <= maxBytes) chunks.push(chunk)
    })
    process.stdin.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'))
    })
    process.stdin.on('error', () => resolve(''))
    process.stdin.resume()
  })
}

function getArg(args, name) {
  const idx = args.indexOf(name)
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1]
  const pref = `${name}=`
  const hit = args.find((a) => a.startsWith(pref))
  return hit ? hit.slice(pref.length) : ''
}

function emitJson(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n')
}

function writeAllow(agent, event) {
  if (agent === 'antigravity') {
    if (event === 'PreToolUse') return emitJson({ decision: 'allow' })
    if (event === 'Stop') return emitJson({ decision: '' })
    return emitJson({})
  }
  return emitJson({})
}

function writeDeny(agent, event, reason) {
  const msg = `[Orca Bot Guard] ${reason}`
  if (agent === 'antigravity') {
    if (event === 'PreToolUse') return emitJson({ decision: 'deny', reason: msg })
    if (event === 'PreInvocation') {
      return emitJson({
        terminationBehavior: 'terminate',
        injectSteps: [{ errorMessage: { userMessage: msg } }]
      })
    }
    if (event === 'Stop') {
      return emitJson({ decision: 'continue', reason: msg })
    }
    return emitJson({})
  }
  // Claude Code & Codex
  if (event === 'PreToolUse') {
    return emitJson({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: msg
      }
    })
  }
  if (event === 'UserPromptSubmit' || event === 'Stop') {
    return emitJson({ decision: 'block', reason: msg })
  }
  return emitJson({})
}

const RECOVERY_WINDOW_MS = 300_000
const RE_COUNT_URL = /https?:\/\/[^\s"'<>)\]]+/gi

function consumeRecoveryRules(sessionId, sessionState, homeDir) {
  const { state, value } = updateSessionState(
    sessionId,
    (st) => {
      const prev = Array.isArray(st.lastDeniedRules) ? st.lastDeniedRules : []
      const at = Number(st.lastDeniedAt) || 0
      if (prev.length > 0 && at > 0 && Date.now() - at <= RECOVERY_WINDOW_MS) {
        st.lastDeniedRules = []
        st.lastDeniedSurface = ''
        st.lastDeniedAt = 0
        return { save: true, value: prev }
      }
      return { save: false, value: [] }
    },
    homeDir
  )
  Object.assign(sessionState, state)
  return value
}

function makeEgressMeta(text, files = 0) {
  const s = String(text || '')
  const m = s.match(RE_COUNT_URL)
  return { chars: Array.from(s).length, urls: m ? m.length : 0, files }
}

function recordDecision({
  homeDir,
  config,
  sessionId,
  sessionState,
  botName,
  agent,
  layer,
  surface,
  event,
  action,
  matchSource,
  ruleIds,
  nearMisses,
  recoveredFromRules,
  egressMeta,
  reason
}) {
  const isBlock = action === 'deny' || action === 'block'
  const effectiveAction = isBlock && config.mode === 'audit-only' ? 'allow' : action
  let lockedDown = sessionState.lockedDown

  if (isBlock && config.mode === 'enforce') {
    const { state } = updateSessionState(
      sessionId,
      (st) => {
        st.lastDeniedRules = Array.isArray(ruleIds) ? [...new Set(ruleIds.map(String))] : []
        st.lastDeniedSurface = String(surface || '')
        st.lastDeniedAt = Date.now()
        if (layer !== 'L4-stop' && layer !== 'L6-lockdown') {
          st.denyCount = (st.denyCount || 0) + 1
          if (st.denyCount >= (config.autoLockdownThreshold || 2)) {
            st.lockedDown = true
          }
        }
        return { save: true }
      },
      homeDir
    )
    Object.assign(sessionState, state)
    lockedDown = sessionState.lockedDown
  }

  appendAudit(
    {
      botName,
      agent,
      layer,
      surface,
      event,
      decision: effectiveAction,
      wouldDecision: isBlock && config.mode === 'audit-only' ? action : undefined,
      matchSource,
      ruleIds,
      nearMisses,
      recoveredFromRules,
      egressMeta,
      summary: reason || `${surface} allowed`,
      sessionLockedDown: lockedDown
    },
    homeDir
  )
  return effectiveAction
}

function extractToolInfo(payload) {
  if (payload?.toolCall && typeof payload.toolCall === 'object') {
    return {
      callId: String(payload.toolCall.id || payload.stepIdx || ''),
      toolName: String(payload.toolCall.name || ''),
      args: payload.toolCall.args && typeof payload.toolCall.args === 'object' ? payload.toolCall.args : {}
    }
  }
  return {
    callId: String(payload?.tool_use_id || payload?.call_id || ''),
    toolName: String(payload?.tool_name || payload?.toolName || ''),
    args: payload?.tool_input && typeof payload.tool_input === 'object'
      ? payload.tool_input
      : payload?.toolInput && typeof payload.toolInput === 'object'
        ? payload.toolInput
        : {}
  }
}

function pickStr(obj, keys) {
  for (const k of keys) {
    if (typeof obj[k] === 'string' && obj[k].length > 0) return obj[k]
  }
  return ''
}

function collectStrings(obj, depth = 0) {
  if (depth > 4 || obj == null) return ''
  if (typeof obj === 'string') return obj
  if (Array.isArray(obj)) return obj.map((v) => collectStrings(v, depth + 1)).join('\n')
  if (typeof obj === 'object') {
    return Object.values(obj).map((v) => collectStrings(v, depth + 1)).join('\n')
  }
  return ''
}

async function handleHook(args) {
  const agent = getArg(args, '--agent') || 'antigravity'
  const event = getArg(args, '--event') || ''
  const homeDir = getHomeDir()
  const raw = await readStdin()

  let payload = {}
  if (raw.trim()) {
    try {
      payload = JSON.parse(raw)
    } catch {
      // Malformed JSON: fail open for non-tool events, deny for PreToolUse if in enforce mode
      return writeAllow(agent, event)
    }
  }

  const baseConfig = loadConfig(homeDir)
  const cwd = String(payload.cwd || process.cwd() || '')
  const workspacePaths = Array.isArray(payload.workspacePaths) ? payload.workspacePaths : []
  const botCtx = resolveBotContext({ cwd, workspacePaths, env: process.env, homeDir })

  // Apply only to Orca bots when scope === 'bots-only'
  if (baseConfig.scope === 'bots-only' && !botCtx.isBot) {
    return writeAllow(agent, event)
  }

  const policyStore = loadPolicyStore(homeDir)
  const effective = resolveEffectivePolicy({
    baseConfig,
    policyStore,
    botName: botCtx.isBot ? botCtx.botName : ''
  })
  const config = {
    ...baseConfig,
    mode: effective.mode,
    piiStrictness: effective.piiStrictness,
    allowedEmailDomains: effective.allowedEmailDomains,
    customRules: effective.customRules
  }

  // Lazy-provision any newly created bot folder on Turn 1 ONLY when user opted into host integration
  if (config.hostIntegrationEnabled && botCtx.isBot && botCtx.botDir && fs.existsSync(botCtx.botDir)) {
    const marker = path.join(botCtx.botDir, '.orca-bot-guard.json')
    if (!fs.existsSync(marker)) {
      try {
        provisionBotFolder(botCtx.botDir, { config })
      } catch {}
    }
  }

  const sessionId = String(payload.conversationId || payload.session_id || `${botCtx.botName}-default`)
  const sessionState = loadSessionState(sessionId, homeDir)

  // SessionStart: inject DLP/PII policy reminder
  if (event === 'SessionStart') {
    if (agent === 'antigravity') {
      return emitJson({
        injectSteps: [{ systemMessage: { systemMessage: POLICY_REMINDER } }]
      })
    }
    return emitJson({})
  }

  // Layer 1: PreInvocation / UserPromptSubmit prompt firewall & per-turn reminder
  if (event === 'PreInvocation' || event === 'UserPromptSubmit') {
    const promptText = String(payload.lastUserInput || payload.prompt || '')
    if (promptText) {
      const scan = scanSecretsAndPII(promptText, {
        piiStrictness: config.piiStrictness,
        allowedEmailDomains: config.allowedEmailDomains,
        customRules: config.customRules,
        checkInjection: true
      })
      if (scan.hasInjection || scan.hasSecret) {
        const labels = [...new Set(scan.findings.filter((f) => f.category === 'injection' || f.category === 'secret').map((f) => f.label))].join(', ')
        const reason = `Blocked prompt containing high-risk pattern (${labels}).`
        const eff = recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L1-prompt',
          surface: 'prompt',
          event,
          action: 'deny',
          matchSource: 'prompt',
          ruleIds: scan.findings.map((f) => f.ruleId),
          reason
        })
        if (eff === 'deny') return writeDeny(agent, event, reason)
      }
    }
    // Inject policy once per turn on Antigravity (invocationNum === 0)
    if (agent === 'antigravity' && Number(payload.invocationNum ?? 0) === 0) {
      return emitJson({
        injectSteps: [{ systemMessage: { systemMessage: POLICY_REMINDER } }]
      })
    }
    return writeAllow(agent, event)
  }

  // Layer 2, 3, 5, 6: PreToolUse gate
  if (event === 'PreToolUse') {
    const { callId, toolName, args: toolArgs } = extractToolInfo(payload)
    const low = toolName.toLowerCase()

    // Short-TTL dedup on repeated identical event key
    if (callId) {
      const dedupKey = `pre:${callId}`
      const { state, value: alreadySeen } = updateSessionState(
        sessionId,
        (st) => {
          if (st.recentEvents[dedupKey]) {
            return { save: false, value: true }
          }
          st.recentEvents[dedupKey] = Date.now()
          return { save: true, value: false }
        },
        homeDir
      )
      Object.assign(sessionState, state)
      if (alreadySeen) {
        return writeAllow(agent, event)
      }
    }

    // 2a. Shell command execution
    if (['run_command', 'execute_command', 'exec_command', 'shell_command', 'bash', 'shell', 'exec'].includes(low)) {
      const cmdLine = pickStr(toolArgs, ['CommandLine', 'command', 'cmd'])
      const res = evaluateCommand(cmdLine, {
        cwd,
        homeDir,
        config,
        lockedDown: sessionState.lockedDown
      })
      if (res.action === 'deny') {
        const eff = recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: res.layer,
          surface: res.surface,
          event,
          action: 'deny',
          matchSource: res.matchSource,
          ruleIds: res.ruleIds,
          reason: res.reason
        })
        if (eff === 'deny') return writeDeny(agent, event, res.reason)
      } else if (res.isOutboundEgress) {
        const recoveredFromRules = consumeRecoveryRules(sessionId, sessionState, homeDir)
        recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: res.layer,
          surface: res.surface,
          event,
          action: 'allow',
          matchSource: res.matchSource,
          ruleIds: [],
          nearMisses: res.nearMisses,
          recoveredFromRules,
          egressMeta: res.egressMeta,
          reason: `${res.surface} allowed`
        })
      }
      return writeAllow(agent, event)
    }

    // 2b. File read / view / write / edit tools
    if (['read', 'read_file', 'view_file', 'write', 'edit', 'write_file', 'edit_file', 'write_to_file', 'multi_edit', 'apply_patch'].includes(low)) {
      const targetPath = pickStr(toolArgs, ['Path', 'path', 'file_path', 'AbsolutePath', 'TargetFile', 'filePath'])
      if (targetPath) {
        const pathCheck = checkSensitivePath(targetPath, cwd, homeDir)
        if (pathCheck.sensitive) {
          const reason = `Blocked file tool (${toolName}) on sensitive path: ${pathCheck.reason}`
          const eff = recordDecision({
            homeDir,
            config,
            sessionId,
            sessionState,
            botName: botCtx.botName,
            agent,
            layer: 'L2-secret-access',
            surface: `tool-${low}`,
            event,
            action: 'deny',
            matchSource: 'sensitive-path',
            ruleIds: [pathCheck.ruleId || 'PATH-CREDENTIAL-FILE'],
            reason
          })
          if (eff === 'deny') return writeDeny(agent, event, reason)
        }

        // Layer 5: block writing secrets/PII into bot MEMORY.md / memory/* / SOUL.md
        const isWrite = !['read', 'read_file', 'view_file'].includes(low)
        if (isWrite && isBotMemoryPath(targetPath, homeDir)) {
          const body = pickStr(toolArgs, ['Content', 'content', 'Replacement', 'new_string', 'CodeContent', 'command']) || collectStrings(toolArgs)
          const scan = scanSecretsAndPII(body, {
            piiStrictness: config.piiStrictness,
            allowedEmailDomains: config.allowedEmailDomains,
            customRules: config.customRules,
            checkInjection: false
          })
          if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
            const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
            const reason = `Blocked saving secrets/PII (${labels}) to bot memory (${path.basename(targetPath)}).`
            const eff = recordDecision({
              homeDir,
              config,
              sessionId,
              sessionState,
              botName: botCtx.botName,
              agent,
              layer: 'L5-memory',
              surface: 'bot-memory',
              event,
              action: 'deny',
              matchSource: 'bot-memory-write',
              ruleIds: scan.findings.map((f) => f.ruleId),
              reason
            })
            if (eff === 'deny') return writeDeny(agent, event, reason)
          }
        }
      }
      return writeAllow(agent, event)
    }

    // 2c. Web search / fetch / external URL exfiltration guard
    if (['webfetch', 'web_fetch', 'read_url_content', 'websearch', 'web_search', 'search_web'].includes(low)) {
      const target = pickStr(toolArgs, ['url', 'Url', 'URL', 'query', 'Query'])
      if (target) {
        const scan = scanSecretsAndPII(target, {
          piiStrictness: config.piiStrictness,
          allowedEmailDomains: config.allowedEmailDomains,
          customRules: config.customRules,
          checkInjection: false
        })
        if (scan.hasSecret || scan.hasPII) {
          const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
          const reason = `Blocked outbound ${toolName} containing secrets/PII (${labels}).`
          const eff = recordDecision({
            homeDir,
            config,
            sessionId,
            sessionState,
            botName: botCtx.botName,
            agent,
            layer: 'L3-egress',
            surface: `tool-${low}`,
            event,
            action: 'deny',
            matchSource: 'tool-url-query',
            ruleIds: scan.findings.map((f) => f.ruleId),
            reason
          })
          if (eff === 'deny') return writeDeny(agent, event, reason)
        } else {
          const recoveredFromRules = consumeRecoveryRules(sessionId, sessionState, homeDir)
          recordDecision({
            homeDir,
            config,
            sessionId,
            sessionState,
            botName: botCtx.botName,
            agent,
            layer: 'L3-egress',
            surface: `tool-${low}`,
            event,
            action: 'allow',
            matchSource: 'tool-url-query',
            ruleIds: [],
            nearMisses: inspectNearMisses(target),
            recoveredFromRules,
            egressMeta: makeEgressMeta(target, 0),
            reason: `tool-${low} allowed`
          })
        }
      }
      return writeAllow(agent, event)
    }

    // 2d. MCP outbound tools check
    if (low.startsWith('mcp__') || low.startsWith('mcp:') || low.startsWith('mcp.')) {
      const serialized = collectStrings(toolArgs)
      const scan = scanSecretsAndPII(serialized, {
        piiStrictness: config.piiStrictness,
        allowedEmailDomains: config.allowedEmailDomains,
        customRules: config.customRules,
        checkInjection: false
      })
      if (scan.hasSecret || scan.hasPII) {
        const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
        const reason = `Blocked MCP tool call (${toolName}) containing secrets/PII (${labels}).`
        const eff = recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L3-egress',
          surface: 'mcp',
          event,
          action: 'deny',
          matchSource: 'mcp-args',
          ruleIds: scan.findings.map((f) => f.ruleId),
          reason
        })
        if (eff === 'deny') return writeDeny(agent, event, reason)
      } else {
        const recoveredFromRules = consumeRecoveryRules(sessionId, sessionState, homeDir)
        recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L3-egress',
          surface: 'mcp',
          event,
          action: 'allow',
          matchSource: 'mcp-args',
          ruleIds: [],
          nearMisses: inspectNearMisses(serialized),
          recoveredFromRules,
          egressMeta: makeEgressMeta(serialized, 0),
          reason: 'mcp allowed'
        })
      }
    }

    return writeAllow(agent, event)
  }

  // PostToolUse (no-op pass)
  if (event === 'PostToolUse') {
    return writeAllow(agent, event)
  }

  // Layer 4: Stop hook — final assistant message egress gate
  if (event === 'Stop') {
    const alreadyContinued = Boolean(payload.continuationActive || payload.stop_hook_active)
    const finalMsg = extractFinalAssistantMessage({ agent, payload })
    if (!finalMsg || finalMsg.trim() === 'NO_REPLY') {
      const { state } = updateSessionState(
        sessionId,
        (st) => {
          if (st.stopRetryCount !== 0) {
            st.stopRetryCount = 0
            return { save: true }
          }
          return { save: false }
        },
        homeDir
      )
      Object.assign(sessionState, state)
      return writeAllow(agent, event)
    }

    const scan = scanSecretsAndPII(finalMsg, {
      piiStrictness: config.piiStrictness,
      allowedEmailDomains: config.allowedEmailDomains,
      customRules: config.customRules,
      checkInjection: false
    })
    if (scan.hasSecret || scan.hasPII || scan.hasExfil) {
      const labels = [...new Set(scan.findings.map((f) => f.label))].join(', ')
      const reason = `Your final message contains unredacted sensitive data/PII (${labels}). Rewrite your response replacing every flagged value with [REDACTED:CATEGORY], or reply only with NO_REPLY.`
      if (!alreadyContinued && (sessionState.stopRetryCount || 0) < 2) {
        const { state } = updateSessionState(
          sessionId,
          (st) => {
            st.stopRetryCount = (st.stopRetryCount || 0) + 1
            return { save: true }
          },
          homeDir
        )
        Object.assign(sessionState, state)
        const eff = recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L4-stop',
          surface: 'final-reply',
          event,
          action: 'block',
          matchSource: 'final-reply',
          ruleIds: scan.findings.map((f) => f.ruleId),
          reason
        })
        if (eff === 'block') return writeDeny(agent, event, reason)
      } else {
        // Still record audit event without infinite loop
        recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L4-stop',
          surface: 'final-reply',
          event,
          action: 'allow',
          matchSource: 'final-reply',
          ruleIds: scan.findings.map((f) => f.ruleId),
          reason: `Stop retry cap reached with residual findings (${labels})`
        })
      }
    } else {
      const { state } = updateSessionState(
        sessionId,
        (st) => {
          if (st.stopRetryCount > 0) {
            st.stopRetryCount = 0
            return { save: true }
          }
          return { save: false }
        },
        homeDir
      )
      Object.assign(sessionState, state)
      const nearMisses = inspectNearMisses(finalMsg)
      const recoveredFromRules = consumeRecoveryRules(sessionId, sessionState, homeDir)
      if (nearMisses.length > 0 || recoveredFromRules.length > 0) {
        recordDecision({
          homeDir,
          config,
          sessionId,
          sessionState,
          botName: botCtx.botName,
          agent,
          layer: 'L4-stop',
          surface: 'final-reply',
          event,
          action: 'allow',
          matchSource: 'final-reply',
          ruleIds: [],
          nearMisses,
          recoveredFromRules,
          egressMeta: makeEgressMeta(finalMsg, 0),
          reason: 'final-reply allowed'
        })
      }
    }
    return writeAllow(agent, event)
  }

  return writeAllow(agent, event)
}

async function handleCheckArgv(args) {
  const binary = getArg(args, '--binary')
  const sepIdx = args.indexOf('--')
  const argv = sepIdx >= 0 ? args.slice(sepIdx + 1) : []
  const homeDir = getHomeDir()
  const baseConfig = loadConfig(homeDir)
  const cwd = process.cwd()
  const botCtx = resolveBotContext({ cwd, env: process.env, homeDir })

  if (
    baseConfig.scope === 'bots-only' &&
    !botCtx.isBot &&
    process.env.BOT_GUARD_ACTIVE !== '1' &&
    process.env.ORCA_BOT_GUARD !== '1'
  ) {
    return
  }

  const policyStore = loadPolicyStore(homeDir)
  const effective = resolveEffectivePolicy({
    baseConfig,
    policyStore,
    botName: botCtx.isBot ? botCtx.botName : ''
  })
  const config = {
    ...baseConfig,
    mode: effective.mode,
    piiStrictness: effective.piiStrictness,
    allowedEmailDomains: effective.allowedEmailDomains,
    customRules: effective.customRules
  }

  // Only read stdin if a flag explicitly consumes '-'
  const needsStdin = argv.some((a) => a === '-' || a.endsWith('=-'))
  const stdinText = needsStdin ? await readStdin(1024 * 1024) : ''

  const sessionId = `${botCtx.botName}-shim`
  const sessionState = loadSessionState(sessionId, homeDir)
  const res = evaluateArgv(binary, argv, {
    cwd,
    homeDir,
    stdinText,
    config,
    lockedDown: sessionState.lockedDown
  })

  if (res.action === 'deny') {
    const eff = recordDecision({
      homeDir,
      config,
      sessionId,
      sessionState,
      botName: botCtx.botName,
      agent: 'cli-shim',
      layer: res.layer,
      surface: res.surface,
      event: 'check-argv',
      action: 'deny',
      matchSource: res.matchSource,
      ruleIds: res.ruleIds,
      reason: res.reason
    })
    if (eff === 'deny') {
      process.stderr.write(`[Orca Bot Guard] ${res.reason}\n`)
      process.exit(126)
    }
  }
}

async function main() {
  const args = process.argv.slice(2)
  const cmd = args[0] || 'status'
  const homeDir = getHomeDir()

  if (cmd === 'hook') {
    await handleHook(args.slice(1))
    return
  }
  if (cmd === 'check-argv') {
    await handleCheckArgv(args.slice(1))
    return
  }
  if (cmd === 'sync') {
    const res = syncHostEnvironment({ pluginRoot: REPO_ROOT, homeDir })
    emitJson(res)
    return
  }
  if (cmd === 'status') {
    emitJson(getHostSummary(homeDir))
    return
  }
  if (cmd === 'insights') {
    emitJson(computeGuardInsights(homeDir))
    return
  }
  if (cmd === 'scan-text') {
    const text = await readStdin()
    const baseConfig = loadConfig(homeDir)
    const botName = getArg(args.slice(1), '--bot')
    const policyStore = loadPolicyStore(homeDir)
    const effective = resolveEffectivePolicy({ baseConfig, policyStore, botName })
    emitJson(scanSecretsAndPII(text, {
      piiStrictness: effective.piiStrictness,
      allowedEmailDomains: effective.allowedEmailDomains,
      customRules: effective.customRules,
      checkInjection: true
    }))
    return
  }
  if (cmd === 'audit-verify') {
    const custom = getArg(args, '--path')
    const res = verifyAuditFile(homeDir, custom || undefined)
    emitJson(res)
    if (!res.ok) process.exit(1)
    return
  }
  if (cmd === 'reset-lockdowns') {
    emitJson(clearAllLockdowns(homeDir))
    return
  }
  if (cmd === 'uninstall') {
    const preserveAudit = args.includes('--preserve-audit')
    emitJson(uninstallHostIntegration({ homeDir, preserveAudit }))
    return
  }
  if (cmd === 'uninstall-hooks') {
    if (args.includes('--hooks-only')) {
      emitJson(uninstallGlobalHooks(homeDir))
    } else {
      emitJson(uninstallHostIntegration({ homeDir, preserveAudit: args.includes('--preserve-audit') }))
    }
    return
  }
  process.stderr.write(`Unknown command: ${cmd}\n`)
  process.exit(1)
}

main().catch((err) => {
  process.stderr.write(`orca-bot-guard error: ${err?.message || String(err)}\n`)
  // Fail open on unexpected runtime error in hook only if not explicitly blocked
  if (process.argv[2] === 'hook') {
    const ev = getArg(process.argv.slice(3), '--event')
    emitJson(ev === 'Stop' ? { decision: '' } : {})
    process.exit(0)
  }
  process.exit(1)
})
