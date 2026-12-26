import { defineCheck } from 'orca/testing'

const disclosure = [
  '~/.gemini/config/hooks.json (merges orca-bot-guard hooks)',
  '~/.claude/settings.json (merges orca-bot-guard hooks)',
  '~/.codex/hooks.json (merges orca-bot-guard hooks)',
  '~/Library/Application Support/Orca/codex-runtime-home/home/hooks.json (if present)',
  '~/.orca/bots/<bot>/{GEMINI.md, .agents/rules/orca-bot-guard.md, skills/orca-bot-guard/SKILL.md, .claude/settings.json, .orca-bot-guard.json}',
  '~/.orca/bot-guard/{bin, shims/{orca,gh,curl}, config.json, policies/, audit.jsonl, state}'
]

const basePolicies = {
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
  botPolicies: {
    'demo-bot': {
      botName: 'demo-bot',
      mode: 'enforce' as const,
      piiStrictness: 'strict' as const,
      emailDomainPolicy: 'extend' as const,
      allowedEmailDomains: 'corp.example.co.jp',
      customRules: [
        {
          id: 'CUSTOM-CUSTOMER_ID-33334444',
          kind: 'regex' as const,
          category: 'pii' as const,
          pattern: 'CUST-\\d{8}',
          label: 'CUSTOMER_ID',
          caseInsensitive: false,
          enabled: true
        }
      ]
    }
  }
}

const baseSummary = {
  version: '0.5.0',
  engine: 'rust-native' as const,
  nativeBinaryPath: '/tmp/.orca/bot-guard/bin/orca-bot-guard',
  hostIntegrationInstalled: true,
  targetPathsDisclosure: disclosure,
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
  policies: basePolicies,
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
      'guard.getState': () => ({
        ...baseSummary,
        hostIntegrationInstalled: false,
        config: { ...baseSummary.config, hostIntegrationEnabled: false },
        policies: { schemaVersion: 1, globalRules: [], botPolicies: {} },
        hooks: baseSummary.hooks.map((h) => ({ ...h, installed: false })),
        bots: baseSummary.bots.map((b) => ({ ...b, provisioned: false }))
      })
    }
  },
  hostEnabled: {
    requests: {
      'guard.getState': () => baseSummary
    }
  },
  policiesTab: {
    requests: {
      'guard.getState': () => baseSummary
    },
    act: [
      { select: { label: 'Bot Guard sections' }, value: 'policies' },
      { select: { label: 'Policy scope' }, value: 'demo-bot' }
    ]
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
