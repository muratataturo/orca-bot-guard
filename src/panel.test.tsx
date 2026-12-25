import { describe, mockHost, mount, test } from 'orca/testing'
import * as panel from './panel.tsx'

function assert(cond: unknown, msg: string): void {
  if (!cond) throw new Error(msg)
}

const sampleSummary = {
  version: '0.4.0',
  engine: 'rust-native' as const,
  nativeBinaryPath: '/tmp/.orca/bot-guard/bin/orca-bot-guard',
  hostIntegrationInstalled: true,
  targetPathsDisclosure: [
    '~/.gemini/config/hooks.json (merges orca-bot-guard hooks)',
    '~/.orca/bot-guard/{bin, shims/{orca,gh,curl}, config.json, audit.jsonl, state}'
  ],
  guardDir: '/tmp/.orca/bot-guard',
  config: {
    hostIntegrationEnabled: true,
    mode: 'enforce' as const,
    scope: 'bots-only' as const,
    piiStrictness: 'strict' as const,
    allowedEmailDomains: 'example.com,example.org,users.noreply.github.com',
    autoLockdownThreshold: 2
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
  recentAudit: [
    {
      timestamp: 1766622000000,
      botName: 'murata-lukeos',
      agent: 'antigravity',
      layer: 'L3-egress',
      surface: 'orca-slack-post',
      event: 'PreToolUse',
      decision: 'deny',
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
        'guard.syncNow': () => sampleSummary,
        'guard.testScan': ({ text }: { text: string }) => ({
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
    assert(p.errors.length === 0, `unexpected panel errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `unexpected panel warnings: ${JSON.stringify(p.warnings)}`)
    assert(p.refusals.length === 0, `unexpected host refusals: ${JSON.stringify(p.refusals)}`)

    const text = p.summary().join('\n')
    assert(text.includes('Bot Guard'), `expected heading in summary: ${text}`)
    p.unmount()
  })

  test('switches tabs to Audit Log and Live Scanner', async () => {
    const host = mockHost({
      requests: {
        'guard.getState': () => sampleSummary,
        'guard.testScan': ({ text }: { text: string }) => ({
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

    await p.select({ label: 'Bot Guard sections' }, 'scanner')
    await p.type({ label: 'Sample text' }, 'contact user@corp.co.jp')
    await p.press({ text: 'Test Redaction' })
    assert(p.errors.length === 0, `scanner tab errors: ${JSON.stringify(p.errors)}`)
    assert(p.warnings.length === 0, `scanner tab warnings: ${JSON.stringify(p.warnings)}`)
    p.unmount()
  })
})
