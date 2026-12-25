import { defineCheck } from 'orca/testing'

const baseSummary = {
  version: '0.2.0',
  engine: 'rust-native' as const,
  nativeBinaryPath: '/tmp/.orca/bot-guard/bin/orca-bot-guard',
  guardDir: '/tmp/.orca/bot-guard',
  config: {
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
      id: 'demo-bot',
      name: 'demo-bot',
      agent: 'antigravity',
      dir: '/tmp/.orca/bots/demo-bot',
      provisioned: true,
      memoryIssues: 0,
      memoryFindings: []
    }
  ],
  memoryFindings: [],
  stats: { total: 0, blocked: 0, wouldBlock: 0, allowed: 0, lockedSessions: 0 },
  recentAudit: []
}

export default defineCheck({
  default: {
    requests: {
      'guard.getState': () => baseSummary
    }
  },
  withBlockedEvents: {
    requests: {
      'guard.getState': () => ({
        ...baseSummary,
        stats: { total: 3, blocked: 2, wouldBlock: 0, allowed: 1, lockedSessions: 1 },
        recentAudit: [
          {
            timestamp: 1766622000000,
            botName: 'demo-bot',
            agent: 'antigravity',
            layer: 'L3-egress',
            surface: 'orca-slack-post',
            event: 'PreToolUse',
            decision: 'deny',
            ruleIds: ['SEC-STRIPE-KEY', 'PII-EMAIL'],
            summary: 'Blocked outbound Slack post containing sensitive data',
            sessionLockedDown: true
          }
        ]
      })
    }
  },
  auditOnlyMode: {
    requests: {
      'guard.getState': () => ({
        ...baseSummary,
        config: { ...baseSummary.config, mode: 'audit-only' as const },
        stats: { total: 1, blocked: 0, wouldBlock: 1, allowed: 0, lockedSessions: 0 }
      })
    }
  }
})
