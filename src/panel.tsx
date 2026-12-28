import {
  atom,
  Badge,
  Button,
  Callout,
  Card,
  Checkbox,
  Code,
  EmptyState,
  Heading,
  Input,
  KeyValue,
  plugin,
  read,
  Row,
  Select,
  set,
  Spinner,
  Stack,
  Tab,
  Table,
  Tabs,
  Text,
  Textarea,
  type PanelContext
} from 'orca'
import './protocol.ts'
import type { BotPolicy, CustomRule } from './core/policy.mjs'
import type { HostSummary } from './core/provisioner.mjs'
import type { TestScanResult } from './protocol.ts'

const GLOBAL_SCOPE = '__global__'

const activeTabAtom = atom('bot-guard-tab', 'overview')
const summaryAtom = atom<HostSummary | null>('bot-guard-summary', null)
const loadingAtom = atom('bot-guard-loading', true)
const statusMsgAtom = atom('bot-guard-status-msg', '')
const scanInputAtom = atom('bot-guard-scan-input', '')
const scanBotAtom = atom('bot-guard-scan-bot', GLOBAL_SCOPE)
const scanResultAtom = atom<TestScanResult | null>('bot-guard-scan-result', null)

// Policies tab state
const policyScopeAtom = atom('bot-guard-policy-scope', GLOBAL_SCOPE)
const customBotInputAtom = atom('bot-guard-custom-bot-input', '')
const polModeAtom = atom<'inherit' | 'enforce' | 'audit-only'>('bot-guard-pol-mode', 'inherit')
const polStrictAtom = atom<'inherit' | 'strict' | 'standard'>('bot-guard-pol-strict', 'inherit')
const polEmailModeAtom = atom<'extend' | 'replace'>('bot-guard-pol-email-mode', 'extend')
const polDomainsAtom = atom('bot-guard-pol-domains', '')

// New custom rule draft
const ruleKindAtom = atom<'keyword' | 'regex'>('bot-guard-rule-kind', 'keyword')
const ruleCategoryAtom = atom<'secret' | 'pii'>('bot-guard-rule-cat', 'secret')
const rulePatternAtom = atom('bot-guard-rule-pattern', '')
const ruleLabelAtom = atom('bot-guard-rule-label', '')
const ruleCaseInsensitiveAtom = atom('bot-guard-rule-ci', false)
const ruleErrorAtom = atom('bot-guard-rule-error', '')

function syncPolicyDraftFromSummary(summary: HostSummary | null, scope: string) {
  if (!summary || scope === GLOBAL_SCOPE) {
    set(polModeAtom, 'inherit')
    set(polStrictAtom, 'inherit')
    set(polEmailModeAtom, 'extend')
    set(polDomainsAtom, '')
    return
  }
  const existing: BotPolicy | undefined = summary.policies?.botPolicies?.[scope]
  set(polModeAtom, existing?.mode ?? 'inherit')
  set(polStrictAtom, existing?.piiStrictness ?? 'inherit')
  set(polEmailModeAtom, existing?.emailDomainPolicy ?? 'extend')
  set(polDomainsAtom, existing?.allowedEmailDomains ?? '')
}

async function loadState() {
  set(loadingAtom, true)
  try {
    const next = await plugin.request('guard.getState')
    set(summaryAtom, next)
    syncPolicyDraftFromSummary(next, read(policyScopeAtom))
    set(statusMsgAtom, '')
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleEnableHostIntegration() {
  set(loadingAtom, true)
  try {
    const next = await plugin.request('guard.enableHostIntegration')
    set(summaryAtom, next)
    set(statusMsgAtom, `Host integration enabled: ${next.bots.length} bot(s) protected.`)
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleSync() {
  set(loadingAtom, true)
  try {
    const next = await plugin.request('guard.syncNow')
    set(summaryAtom, next)
    set(statusMsgAtom, `Synced ${next.bots.length} bot(s) and global hooks.`)
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleUninstallHostIntegration() {
  set(loadingAtom, true)
  try {
    const res = await plugin.request('guard.uninstallHostIntegration', { preserveAudit: false })
    set(summaryAtom, res.state)
    set(
      statusMsgAtom,
      `Removed ${res.uninstall.removedHooks.length} hook file(s), cleaned ${res.uninstall.cleanedBots.length} bot folder(s), removed shims.`
    )
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleResetLockdowns() {
  set(loadingAtom, true)
  try {
    const res = await plugin.request('guard.clearLockdowns')
    set(summaryAtom, res.state)
    set(statusMsgAtom, `Cleared ${res.cleared} session lockdown state(s).`)
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleScanMemory() {
  set(loadingAtom, true)
  try {
    const next = await plugin.request('guard.scanMemory')
    set(summaryAtom, next)
    set(
      statusMsgAtom,
      next.memoryFindings.length === 0
        ? 'All bot MEMORY.md files are clean.'
        : `Found ${next.memoryFindings.length} memory alert(s).`
    )
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleSaveBotPolicy() {
  const scope = read(policyScopeAtom)
  if (scope === GLOBAL_SCOPE) return
  set(loadingAtom, true)
  set(ruleErrorAtom, '')
  try {
    const res = await plugin.request('guard.saveBotPolicy', {
      botName: scope,
      mode: read(polModeAtom),
      piiStrictness: read(polStrictAtom),
      emailDomainPolicy: read(polEmailModeAtom),
      allowedEmailDomains: read(polDomainsAtom)
    })
    set(summaryAtom, res.state)
    if (!res.ok) {
      set(ruleErrorAtom, res.error || 'Failed to save bot policy.')
    } else {
      syncPolicyDraftFromSummary(res.state, scope)
      set(statusMsgAtom, `Saved policy override for "${scope}".`)
    }
  } catch (err) {
    set(ruleErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleResetBotPolicy() {
  const scope = read(policyScopeAtom)
  if (scope === GLOBAL_SCOPE) return
  set(loadingAtom, true)
  set(ruleErrorAtom, '')
  try {
    const res = await plugin.request('guard.resetBotPolicy', { botName: scope })
    set(summaryAtom, res.state)
    syncPolicyDraftFromSummary(res.state, scope)
    set(statusMsgAtom, `Reset policy overrides for "${scope}" to global defaults.`)
  } catch (err) {
    set(ruleErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleAddRule() {
  const pattern = read(rulePatternAtom).trim()
  if (!pattern) {
    set(ruleErrorAtom, 'Enter a keyword or regex pattern.')
    return
  }
  const scope = read(policyScopeAtom)
  set(loadingAtom, true)
  set(ruleErrorAtom, '')
  try {
    const payload: {
      botName?: string
      kind: 'keyword' | 'regex'
      category: 'secret' | 'pii'
      pattern: string
      label?: string
      caseInsensitive: boolean
    } = {
      kind: read(ruleKindAtom),
      category: read(ruleCategoryAtom),
      pattern,
      caseInsensitive: read(ruleCaseInsensitiveAtom)
    }
    if (scope !== GLOBAL_SCOPE) payload.botName = scope
    const lbl = read(ruleLabelAtom).trim()
    if (lbl) payload.label = lbl
    const res = await plugin.request('guard.addCustomRule', payload)
    set(summaryAtom, res.state)
    if (!res.ok) {
      set(ruleErrorAtom, res.error || 'Invalid custom rule.')
    } else {
      set(rulePatternAtom, '')
      set(ruleLabelAtom, '')
      set(ruleCaseInsensitiveAtom, false)
      set(statusMsgAtom, `Added rule "${res.rule?.label ?? pattern}" to ${scope === GLOBAL_SCOPE ? 'Global' : scope}.`)
    }
  } catch (err) {
    set(ruleErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleRemoveRule(ruleId: string, scope: string) {
  set(loadingAtom, true)
  set(ruleErrorAtom, '')
  try {
    const payload: { botName?: string; ruleId: string } = { ruleId }
    if (scope !== GLOBAL_SCOPE) payload.botName = scope
    const res = await plugin.request('guard.removeCustomRule', payload)
    set(summaryAtom, res.state)
    set(statusMsgAtom, `Removed rule from ${scope === GLOBAL_SCOPE ? 'Global' : scope}.`)
  } catch (err) {
    set(ruleErrorAtom, err instanceof Error ? err.message : String(err))
  } finally {
    set(loadingAtom, false)
  }
}

async function handleTestScan() {
  const text = read(scanInputAtom)
  if (!text.trim()) {
    set(scanResultAtom, null)
    return
  }
  const botScope = read(scanBotAtom)
  try {
    const payload: { text: string; botName?: string } = { text }
    if (botScope !== GLOBAL_SCOPE) payload.botName = botScope
    const res = await plugin.request('guard.testScan', payload)
    set(scanResultAtom, res)
  } catch (err) {
    set(statusMsgAtom, err instanceof Error ? err.message : String(err))
  }
}

export function setup(ctx: PanelContext) {
  ctx.subscriptions.push(
    plugin.on('guard.stateChanged', (next) => {
      set(summaryAtom, next)
      set(loadingAtom, false)
    })
  )
  void loadState()
}

export default function BotGuardPanel() {
  const tab = read(activeTabAtom)
  const summary = read(summaryAtom)
  const loading = read(loadingAtom)
  const statusMsg = read(statusMsgAtom)
  const scanInput = read(scanInputAtom)
  const scanBot = read(scanBotAtom)
  const scanResult = read(scanResultAtom)

  const policyScope = read(policyScopeAtom)
  const customBotInput = read(customBotInputAtom)
  const polMode = read(polModeAtom)
  const polStrict = read(polStrictAtom)
  const polEmailMode = read(polEmailModeAtom)
  const polDomains = read(polDomainsAtom)
  const ruleKind = read(ruleKindAtom)
  const ruleCategory = read(ruleCategoryAtom)
  const rulePattern = read(rulePatternAtom)
  const ruleLabel = read(ruleLabelAtom)
  const ruleCI = read(ruleCaseInsensitiveAtom)
  const ruleError = read(ruleErrorAtom)

  if (!summary && loading) {
    return (
      <Stack gap="md">
        <Heading level={2}>Bot Guard</Heading>
        <Spinner label="Loading Bot Guard state..." />
      </Stack>
    )
  }

  const mode = summary?.config.mode ?? 'enforce'
  const hostEnabled = Boolean(summary?.config.hostIntegrationEnabled)
  const hostInstalled = Boolean(summary?.hostIntegrationInstalled)
  const bots = summary?.bots ?? []
  const hooks = summary?.hooks ?? summary?.hooksSynced ?? []
  const recentAudit = summary?.recentAudit ?? []
  const stats = summary?.stats ?? { total: 0, blocked: 0, wouldBlock: 0, allowed: 0, lockedSessions: 0 }
  const memAlerts = summary?.memoryFindings ?? []
  const disclosure = summary?.targetPathsDisclosure ?? []
  const policies = summary?.policies ?? { schemaVersion: 1, globalRules: [], botPolicies: {} }
  const insights = summary?.insights ?? {
    egressAllowedCount: 0,
    nearMissEventCount: 0,
    recoveryCount: 0,
    ruleHits: [],
    nearMissHits: [],
    falsePositiveSuspects: [],
    promotionCandidates: []
  }

  const botNames = [...new Set([...bots.map((b) => b.name), ...Object.keys(policies.botPolicies)])].sort()
  if (policyScope !== GLOBAL_SCOPE && !botNames.includes(policyScope)) {
    botNames.push(policyScope)
    botNames.sort()
  }
  const scopeOptions = [
    { value: GLOBAL_SCOPE, label: 'Global (All Orca Bots)' },
    ...botNames.map((n) => ({ value: n, label: `Bot: ${n}` }))
  ]
  const activeRules: CustomRule[] =
    policyScope === GLOBAL_SCOPE
      ? policies.globalRules
      : policies.botPolicies[policyScope]?.customRules ?? []
  const totalRuleCount =
    policies.globalRules.length +
    Object.values(policies.botPolicies).reduce((acc, p) => acc + (p.customRules?.length || 0), 0)

  return (
    <Stack gap="md">
      <Row align="center" justify="between" wrap>
        <Row gap="xs" align="center">
          <Heading level={2}>Bot Guard</Heading>
          <Badge tone={mode === 'enforce' ? 'success' : 'warning'}>{mode}</Badge>
        </Row>
        <Row gap="xs">
          {hostEnabled ? (
            <Button size="xs" icon="refresh" disabled={loading} onPress={() => void handleSync()}>
              Sync
            </Button>
          ) : null}
          <Button size="xs" variant="outline" disabled={loading} onPress={() => void handleResetLockdowns()}>
            Reset Locks
          </Button>
        </Row>
      </Row>

      {statusMsg ? (
        <Callout tone="accent" title="Status">
          <Text size="xs">{statusMsg}</Text>
        </Callout>
      ) : null}

      <Tabs
        label="Bot Guard sections"
        value={tab}
        onChange={(v) => set(activeTabAtom, v)}
      >
        <Tab value="overview" label="Overview" icon="bot">
          <Stack gap="sm">
            <Callout
              tone={memAlerts.length > 0 ? 'warning' : !hostEnabled ? 'neutral' : mode === 'enforce' ? 'success' : 'accent'}
              title={
                memAlerts.length > 0
                  ? `${memAlerts.length} memory alert(s) found`
                  : hostEnabled
                    ? `7-Layer DLP & PII Defense Active (v${summary?.version ?? '0.5.0'})`
                    : `In-App Hooks Active (v${summary?.version ?? '0.5.0'}) — Host Integration Off`
              }
            >
              <Text size="xs">
                Engine: {summary?.engine ?? 'js-fallback'} | Scope: {summary?.config.scope ?? 'bots-only'} | Notify: {summary?.config.desktopNotifications ?? 'important-only'} | Custom rules: {totalRuleCount} | Blocked: {stats.blocked}
              </Text>
            </Callout>

            <Card
              title="Host Integration (Opt-In)"
              description={
                hostEnabled || hostInstalled
                  ? 'Multi-agent global hooks, CLI shims, ~/.orca/bot-guard/policies/, and ~/.orca/bots/* rules are installed.'
                  : 'Off by default: zero files are written outside Orca unless you opt in below.'
              }
            >
              <Stack gap="xs">
                {disclosure.length > 0 ? (
                  <Code block>{disclosure.join('\n')}</Code>
                ) : null}
                <Row gap="xs" wrap>
                  {!hostEnabled ? (
                    <Button
                      size="xs"
                      tone="accent"
                      icon="check"
                      disabled={loading}
                      onPress={() => void handleEnableHostIntegration()}
                    >
                      Enable Host Integration
                    </Button>
                  ) : null}
                  {hostEnabled || hostInstalled ? (
                    <Button
                      size="xs"
                      variant="outline"
                      tone="danger"
                      icon="delete"
                      disabled={loading}
                      onPress={() => void handleUninstallHostIntegration()}
                    >
                      Disable & Remove Host Files
                    </Button>
                  ) : null}
                </Row>
              </Stack>
            </Card>

            <Card title="Protected Orca Bots" description="Automatically provisioned when Host Integration is enabled">
              {bots.length === 0 ? (
                <EmptyState
                  title="No Orca bots found yet"
                  description="When Host Integration is enabled, future bots under ~/.orca/bots/ are protected automatically."
                  icon="bot"
                />
              ) : (
                <Table
                  label="Protected Orca bots"
                  columns={[
                    { key: 'name', label: 'Bot' },
                    { key: 'agent', label: 'Agent' },
                    { key: 'guard', label: 'Guard' },
                    { key: 'memory', label: 'Memory' }
                  ]}
                  rows={bots.map((b) => ({
                    key: b.dir,
                    cells: {
                      name: b.name,
                      agent: b.agent,
                      guard: b.provisioned ? 'Active' : 'Not Provisioned',
                      memory: b.memoryIssues === 0 ? 'Clean' : `${b.memoryIssues} Alert`
                    }
                  }))}
                />
              )}
              <Row gap="xs">
                <Button size="xs" variant="outline" icon="search" disabled={loading} onPress={() => void handleScanMemory()}>
                  Audit Memory Files
                </Button>
              </Row>
            </Card>

            <Card title="Global Hook Layers" description="Multi-agent enforcement on Turn 1 (opt-in)">
              <KeyValue
                items={[
                  {
                    label: 'engine',
                    value: summary?.engine === 'rust-native' ? 'rust-native (fast)' : 'js-fallback',
                    tone: summary?.engine === 'rust-native' ? 'success' : 'accent'
                  },
                  ...hooks.map((h) => ({
                    label: h.agent,
                    value: h.installed || h.ok ? 'Installed' : 'Not installed',
                    tone: h.installed || h.ok ? ('success' as const) : ('neutral' as const)
                  }))
                ]}
              />
            </Card>
          </Stack>
        </Tab>

        <Tab value="policies" label="Policies" icon="layers">
          <Stack gap="sm">
            <Card
              title="Target Scope"
              description={
                hostEnabled
                  ? 'Stored outside bot folders in ~/.orca/bot-guard/policies/ (protected from agent access).'
                  : 'Stored inside Orca private plugin storage (zero external writes while Host Integration is off).'
              }
            >
              <Stack gap="xs">
                <Select
                  label="Policy scope"
                  value={policyScope}
                  options={scopeOptions}
                  onChange={(v) => {
                    set(policyScopeAtom, v)
                    set(ruleErrorAtom, '')
                    syncPolicyDraftFromSummary(summary, v)
                  }}
                />
                <Row gap="xs" align="end">
                  <Input
                    label="Configure specific bot by name"
                    placeholder="e.g. support-bot"
                    value={customBotInput}
                    onChange={(v) => set(customBotInputAtom, v)}
                  />
                  <Button
                    size="xs"
                    variant="outline"
                    onPress={() => {
                      const nextBot = read(customBotInputAtom).trim()
                      if (!nextBot || nextBot === GLOBAL_SCOPE) return
                      set(policyScopeAtom, nextBot)
                      set(customBotInputAtom, '')
                      set(ruleErrorAtom, '')
                      syncPolicyDraftFromSummary(summary, nextBot)
                    }}
                  >
                    Select
                  </Button>
                </Row>
              </Stack>
            </Card>

            {policyScope !== GLOBAL_SCOPE ? (
              <Card
                title={`Bot Overrides: ${policyScope}`}
                description="Overrides inherit global defaults unless explicitly changed. Email domains can extend or replace global allowed domains."
              >
                <Stack gap="xs">
                  <Select
                    label="Protection mode"
                    value={polMode}
                    options={[
                      { value: 'inherit', label: 'Inherit global' },
                      { value: 'enforce', label: 'Enforce (Block leaks)' },
                      { value: 'audit-only', label: 'Audit only (Log only)' }
                    ]}
                    onChange={(v) => set(polModeAtom, v as 'inherit' | 'enforce' | 'audit-only')}
                  />
                  <Select
                    label="PII strictness"
                    value={polStrict}
                    options={[
                      { value: 'inherit', label: 'Inherit global' },
                      { value: 'strict', label: 'Strict' },
                      { value: 'standard', label: 'Standard' }
                    ]}
                    onChange={(v) => set(polStrictAtom, v as 'inherit' | 'strict' | 'standard')}
                  />
                  <Select
                    label="Email domain merge mode"
                    value={polEmailMode}
                    options={[
                      { value: 'extend', label: 'Extend global allowlist' },
                      { value: 'replace', label: 'Replace global allowlist (blank blocks all)' }
                    ]}
                    onChange={(v) => set(polEmailModeAtom, v as 'extend' | 'replace')}
                  />
                  <Input
                    label="Bot allowed email domains"
                    placeholder="e.g. corp.example.co.jp,partner.jp"
                    value={polDomains}
                    onChange={(v) => set(polDomainsAtom, v)}
                  />
                  <Row gap="xs" wrap>
                    <Button size="xs" tone="accent" icon="check" disabled={loading} onPress={() => void handleSaveBotPolicy()}>
                      Save Bot Policy
                    </Button>
                    <Button size="xs" variant="outline" disabled={loading} onPress={() => void handleResetBotPolicy()}>
                      Reset Bot Policy
                    </Button>
                  </Row>
                </Stack>
              </Card>
            ) : null}

            <Card
              title={policyScope === GLOBAL_SCOPE ? 'Global Custom NG Rules' : `Custom NG Rules for ${policyScope}`}
              description="Additive: both Global and Bot rules apply together, including obfuscated (full-width, URL, Base64) text."
            >
              <Stack gap="xs">
                {ruleError ? (
                  <Callout tone="danger" title="Rule Error">
                    <Text size="xs">{ruleError}</Text>
                  </Callout>
                ) : null}
                <Row gap="xs" wrap>
                  <Select
                    label="Rule type"
                    value={ruleKind}
                    options={[
                      { value: 'keyword', label: 'Keyword' },
                      { value: 'regex', label: 'Regex (ReDoS-safe)' }
                    ]}
                    onChange={(v) => set(ruleKindAtom, v as 'keyword' | 'regex')}
                  />
                  <Select
                    label="Category"
                    value={ruleCategory}
                    options={[
                      { value: 'secret', label: 'Secret' },
                      { value: 'pii', label: 'PII' }
                    ]}
                    onChange={(v) => set(ruleCategoryAtom, v as 'secret' | 'pii')}
                  />
                </Row>
                <Input
                  label="Pattern"
                  placeholder={ruleKind === 'regex' ? 'e.g. CUST-\\d{8}' : 'e.g. Confidential-Project-X'}
                  value={rulePattern}
                  onChange={(v) => set(rulePatternAtom, v)}
                />
                <Input
                  label="Redaction label"
                  placeholder="e.g. CUSTOMER_ID"
                  value={ruleLabel}
                  onChange={(v) => set(ruleLabelAtom, v)}
                />
                <Checkbox
                  label="Case-insensitive"
                  checked={ruleCI}
                  onChange={(v) => set(ruleCaseInsensitiveAtom, v)}
                />
                <Row gap="xs">
                  <Button size="xs" icon="add" disabled={loading} onPress={() => void handleAddRule()}>
                    Add Custom Rule
                  </Button>
                </Row>

                {activeRules.length === 0 ? (
                  <EmptyState
                    title="No custom rules yet"
                    description="Add keywords or ReDoS-safe regexes to block company-specific IDs or phrases."
                    icon="layers"
                  />
                ) : (
                  <Stack gap="xs">
                    {activeRules.map((r) => (
                      <Card key={r.id}>
                        <Row justify="between" align="center" gap="xs" wrap>
                          <Stack gap="none">
                            <Row gap="xs" align="center">
                              <Badge tone={r.category === 'secret' ? 'danger' : 'warning'}>{r.label}</Badge>
                              <Text size="xs" muted>{r.kind}{r.caseInsensitive ? ' (i)' : ''}</Text>
                            </Row>
                            <Code>{r.pattern}</Code>
                          </Stack>
                          <Button
                            size="xs"
                            variant="outline"
                            tone="danger"
                            icon="delete"
                            disabled={loading}
                            onPress={() => void handleRemoveRule(r.id, policyScope)}
                          >
                            Remove
                          </Button>
                        </Row>
                      </Card>
                    ))}
                  </Stack>
                )}
              </Stack>
            </Card>
          </Stack>
        </Tab>

        <Tab value="audit" label="Audit & Insights" icon="file-text">
          <Stack gap="sm">
            <Card
              title="Operational Insights"
              description="Zero-raw-data signals for false positives, slip-through near-misses, and cross-bot rule promotion."
            >
              <Stack gap="xs">
                <KeyValue
                  items={[
                    { label: 'Egress Allowed', value: String(insights.egressAllowedCount), tone: 'neutral' },
                    {
                      label: 'Near-Miss Signals',
                      value: String(insights.nearMissEventCount),
                      tone: insights.nearMissEventCount > 0 ? 'accent' : 'neutral'
                    },
                    {
                      label: 'Retry Recoveries',
                      value: String(insights.recoveryCount),
                      tone: insights.recoveryCount > 0 ? 'warning' : 'neutral'
                    },
                    {
                      label: 'Promotion Candidates',
                      value: String(insights.promotionCandidates.length),
                      tone: insights.promotionCandidates.length > 0 ? 'accent' : 'neutral'
                    }
                  ]}
                />
                {insights.falsePositiveSuspects.length > 0 ? (
                  <Stack gap="none">
                    <Text size="xs" muted>False-Positive / Friction Suspects</Text>
                    <KeyValue
                      items={insights.falsePositiveSuspects.slice(0, 6).map((fp) => ({
                        label: fp.ruleId,
                        value: `${fp.deniedCount} denied / ${fp.recoveredCount} recovered (${fp.reason}; ${fp.topSources.join(', ') || 'unspecified'})`,
                        tone: 'warning' as const
                      }))}
                    />
                  </Stack>
                ) : null}
                {insights.nearMissHits.length > 0 ? (
                  <Stack gap="none">
                    <Text size="xs" muted>Slip-Through Near-Miss Signals</Text>
                    <KeyValue
                      items={insights.nearMissHits.slice(0, 6).map((nm) => ({
                        label: nm.signalId,
                        value: `${nm.count} event(s) on ${nm.surfaces.join(', ') || '-'}`,
                        tone: 'accent' as const
                      }))}
                    />
                  </Stack>
                ) : null}
                {insights.promotionCandidates.length > 0 ? (
                  <Stack gap="none">
                    <Text size="xs" muted>Cross-Bot Promotion Candidates</Text>
                    <KeyValue
                      items={insights.promotionCandidates.slice(0, 6).map((pc) => ({
                        label: pc.label,
                        value: `${pc.bots.join(', ')} (${pc.reason})`,
                        tone: 'success' as const
                      }))}
                    />
                  </Stack>
                ) : null}
              </Stack>
            </Card>
            {recentAudit.length === 0 ? (
              <EmptyState
                title="No audit events yet"
                description="Blocked prompts, sensitive reads, outbound leaks, allowed egress telemetry, and Stop gate actions appear here with zero raw secrets."
                icon="file-text"
              />
            ) : (
              <Table
                label="Recent DLP and PII audit events"
                columns={[
                  { key: 'when', label: 'When' },
                  { key: 'bot', label: 'Bot' },
                  { key: 'decision', label: 'Decision' },
                  { key: 'layer', label: 'Layer' },
                  { key: 'rules', label: 'Rules / Signals' }
                ]}
                rows={recentAudit.map((r, i) => {
                  const baseDec = r.wouldDecision ? `would-${r.wouldDecision}` : r.decision
                  const decTag =
                    r.decision === 'allow' && r.recoveredFromRules && r.recoveredFromRules.length > 0
                      ? `${baseDec} [recovered]`
                      : r.decision === 'allow' && r.nearMisses && r.nearMisses.length > 0
                        ? `${baseDec} [near-miss]`
                        : baseDec
                  const layerLabel = r.matchSource ? `${r.layer} (${r.matchSource})` : r.layer
                  const rulesOrSignals =
                    r.ruleIds.length > 0
                      ? r.ruleIds.join(', ')
                      : r.nearMisses && r.nearMisses.length > 0
                        ? r.nearMisses.join(', ')
                        : '-'
                  return {
                    key: `${r.timestamp}-${i}`,
                    cells: {
                      when: { type: 'relative', at: r.timestamp },
                      bot: r.botName,
                      decision: decTag,
                      layer: layerLabel,
                      rules: rulesOrSignals
                    }
                  }
                })}
              />
            )}
          </Stack>
        </Tab>

        <Tab value="scanner" label="Live Scanner" icon="search">
          <Stack gap="sm">
            <Card title="Test Redaction" description="Verify secret, PII, obfuscation & custom rule detection locally">
              <Stack gap="xs">
                <Select
                  label="Simulate as Bot"
                  value={scanBot}
                  options={[
                    { value: GLOBAL_SCOPE, label: 'Global policy only' },
                    ...botNames.map((n) => ({ value: n, label: `Bot: ${n}` }))
                  ]}
                  onChange={(v) => set(scanBotAtom, v)}
                />
                <Textarea
                  label="Sample text"
                  placeholder="Paste text to test secret/PII/custom-rule detection and redaction..."
                  rows={4}
                  value={scanInput}
                  onChange={(v) => set(scanInputAtom, v)}
                />
                <Row gap="xs">
                  <Button size="xs" icon="check" onPress={() => void handleTestScan()}>
                    Test Redaction
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    onPress={() => {
                      set(scanInputAtom, '')
                      set(scanResultAtom, null)
                    }}
                  >
                    Clear
                  </Button>
                </Row>
              </Stack>
            </Card>

            {scanResult ? (
              <Card title="Result">
                <Stack gap="xs">
                  <Row gap="xs" align="center">
                    <Badge tone={scanResult.shouldBlock ? 'danger' : 'success'}>
                      {scanResult.shouldBlock ? 'Would Block' : 'Clean'}
                    </Badge>
                    <Text size="xs" muted>
                      {scanResult.findings.length} finding(s)
                    </Text>
                  </Row>
                  {scanResult.findings.length > 0 ? (
                    <KeyValue
                      items={scanResult.findings.map((f) => ({
                        label: f.ruleId,
                        value: `${f.label} (#${f.hash})`,
                        tone: 'danger'
                      }))}
                    />
                  ) : null}
                  <Code block>{scanResult.redactedText}</Code>
                </Stack>
              </Card>
            ) : null}
          </Stack>
        </Tab>
      </Tabs>
    </Stack>
  )
}
