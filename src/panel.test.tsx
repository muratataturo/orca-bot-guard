import { describe, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel.tsx'

function assert(cond: unknown, msg: string): void {
  if (!cond) throw new Error(msg)
}

const sampleSummary = {
  version: '0.5.3',
  engine: 'rust-native' as const,
  nativeBinaryPath: '/tmp/.orca/bot-guard/bin/orca-bot-guard',
  hostIntegrationInstalled: true,
  targetPathsDisclosure: [
    '~/.gemini/config/hooks.json (merges orca-bot-guard hooks)',
    '~/.orca/bot-guard/{bin, shims/{orca,gh,curl}, config.json, policies/, audit.jsonl, state}'
  ],
  guardDir: '/tmp/.orca/bot-guard',
  config: {
    hostIntegrationEnabled: true,
    mode: 'enforce' as const,
    scope: 'bots-only' as const,
    piiStrictness: 'strict' as const,
    allowedEmailDomains: 'example.com,example.org,users.noreply.github.com',
    autoLockdownThreshold: 2,
    desktopNotifications: 'important-only' as const
  },
  policies: {
    schemaVersion: 1,
    globalRules: [
      {
        id: 'CUSTOM-CONFIDENTIAL-11112222',
        kind: 'keyword' as const,
        category: 'secret' as const,
        pattern: 'PROJECT-OMEGA',
        label: 'CONFIDENTIAL',
        caseInsensitive: false,
        enabled: true
      }
    ],
    botPolicies: {}
  },
  hooks: [
    { agent: 'antigravity', path: '~/.gemini/config/hooks.json', installed: true },
    { agent: 'claude-code', path: '~/.claude/settings.json', installed: true },
    { agent: 'codex', path: '~/.codex/hooks.json', installed: true }
  ],
  bots: [
    {
      id: 'b1',
      name: 'murata-lukeos',
      agent: 'antigravity',
      dir: '/tmp/.orca/bots/murata-lukeos',
      provisioned: true,
      memoryIssues: 0,
      memoryFindings: []
    }
  ],
  memoryFindings: [],
  stats: { total: 4, blocked: 2, wouldBlock: 0, allowed: 2, lockedSessions: 0 },
  insights: {
    egressAllowedCount: 1,
    nearMissEventCount: 1,
    recoveryCount: 1,
    ruleHits: [
      {
        ruleId: 'SEC-STRIPE-KEY',
        isCustom: false,
        deniedCount: 2,
        recoveredCount: 1,
        bots: ['murata-lukeos'],
        topSources: ['inline-args']
      }
    ],
    nearMissHits: [
      {
        signalId: 'NM-STRUCTURED-KV-LINE',
        count: 1,
        bots: ['murata-lukeos'],
        surfaces: ['orca-slack-post']
      }
    ],
    falsePositiveSuspects: [
      {
        ruleId: 'SEC-STRIPE-KEY',
        bots: ['murata-lukeos'],
        deniedCount: 2,
        recoveredCount: 1,
        topSources: ['inline-args'],
        reason: 'retry-recovery'
      }
    ],
    promotionCandidates: [
      {
        label: 'STRIPE_RECEIPT_URL',
        kind: 'regex',
        category: 'pii',
        bots: ['murata-lukeos', 'billing-bot'],
        deniedCount: 3,
        reason: 'defined-in-multiple-bots'
      }
    ]
  },
  recentAudit: [
    {
      timestamp: 1766622000000,
      botName: 'murata-lukeos',
      agent: 'antigravity',
      layer: 'L3-egress',
      surface: 'orca-slack-post',
      event: 'PreToolUse',
      decision: 'deny',
      matchSource: 'inline-args',
      ruleIds: ['SEC-STRIPE-KEY'],
      summary: 'Blocked outbound Slack post',
      sessionLockedDown: false
    }
  ]
}

describe('orca-bot-guard panel', () => {
  test('renders overview, bots table, and hook status without errors or warnings', async () => {
    const host = mockHost({
      requests: {
        'guard.getState': () => sampleSummary,
        'guard.syncNow': () => sampleSummary
      }
    })
    const p = await mount(panel, { host })
    assert(p.errors.length === 0, `unexpected panel errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `unexpected panel warnings: ${JSON.stringify(p.warnings)}`)
    assert(p.refusals.length === 0, `unexpected host refusals: ${JSON.stringify(p.refusals)}`)

    const text = p.summary().join('\n')
    assert(text.includes('Bot Guard'), `expected heading in summary: ${text}`)
    p.unmount()
  })

  test('switches tabs to Policies, adds/removes a custom rule, and saves bot policy override', async () => {
    let state = structuredClone(sampleSummary)
    const host = mockHost({
      requests: {
        'guard.getState': () => state,
        'guard.addCustomRule': (input: { pattern: string; label?: string; kind: 'keyword' | 'regex'; category: 'secret' | 'pii' }) => {
          const rule = {
            id: 'CUSTOM-TEST-9999',
            kind: input.kind,
            category: input.category,
            pattern: input.pattern,
            label: input.label || 'CUSTOM',
            caseInsensitive: false,
            enabled: true
          }
          state = {
            ...state,
            policies: { ...state.policies, globalRules: [...state.policies.globalRules, rule] }
          }
          return { ok: true, rule, state }
        },
        'guard.removeCustomRule': ({ ruleId }: { ruleId: string }) => {
          state = {
            ...state,
            policies: {
              ...state.policies,
              globalRules: state.policies.globalRules.filter((r) => r.id !== ruleId)
            }
          }
          return { ok: true, state }
        },
        'guard.saveBotPolicy': (input: { botName: string; mode: 'inherit' | 'enforce' | 'audit-only' }) => {
          state = {
            ...state,
            policies: {
              ...state.policies,
              botPolicies: {
                ...state.policies.botPolicies,
                [input.botName]: {
                  botName: input.botName,
                  mode: input.mode,
                  piiStrictness: 'inherit',
                  emailDomainPolicy: 'extend',
                  allowedEmailDomains: 'corp.jp',
                  customRules: []
                }
              }
            }
          }
          return { ok: true, state }
        }
      }
    })
    const p = await mount(panel, { host })
    await p.select({ label: 'Bot Guard sections' }, 'policies')
    await p.type({ label: 'Pattern' }, 'CUST-12345')
    await p.type({ label: 'Redaction label' }, 'CUSTOMER_ID')
    await p.press({ text: 'Add Custom Rule' })
    assert(p.errors.length === 0, `policies tab add errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `policies tab warnings: ${JSON.stringify(p.warnings)}`)
    assert(
      state.policies.globalRules.length === 2,
      `expected rule added (len=${state.policies.globalRules.length}, summary=${p.summary().join(' | ')})`
    )

    await p.select({ label: 'Policy scope' }, 'murata-lukeos')
    await p.press({ text: 'Save Bot Policy' })
    assert(p.errors.length === 0, `policies save errors: ${JSON.stringify(p.errors)}`)
    assert(Boolean(state.policies.botPolicies['murata-lukeos']), 'expected bot policy saved')
    p.unmount()
  })

  test('switches tabs to Audit Log and Live Scanner with bot simulator', async () => {
    const host = mockHost({
      requests: {
        'guard.getState': () => sampleSummary,
        'guard.testScan': ({ text }: { text: string; botName?: string }) => ({
          findings: [{ ruleId: 'PII-EMAIL', category: 'pii', label: 'EMAIL', score: 0.8, hash: 'abc123' }],
          redactedText: text.replace(/[^\s]+@[^\s]+/g, '[REDACTED:EMAIL:abc123]'),
          hasSecret: false,
          hasPII: true,
          hasExfil: false,
          hasInjection: false,
          shouldBlock: true
        })
      }
    })
    const p = await mount(panel, { host })
    await p.select({ label: 'Bot Guard sections' }, 'audit')
    assert(p.errors.length === 0, `audit tab errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `audit tab warnings: ${JSON.stringify(p.warnings)}`)
    const auditText = p.summary().join('\n')
    assert(auditText.includes('Audit & Insights'), `expected Audit & Insights tab selected: ${auditText}`)
    assert(auditText.includes('Recent DLP and PII audit events'), `expected audit table in audit tab: ${auditText}`)

    await p.select({ label: 'Bot Guard sections' }, 'scanner')
    await p.select({ label: 'Simulate as Bot' }, 'murata-lukeos')
    await p.type({ label: 'Sample text' }, 'contact user@corp.co.jp')
    await p.press({ text: 'Test Redaction' })
    assert(p.errors.length === 0, `scanner tab errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `scanner tab warnings: ${JSON.stringify(p.warnings)}`)
    p.unmount()
  })
})
