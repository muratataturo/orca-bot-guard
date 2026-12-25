import {
  atom,
  Badge,
  Button,
  Callout,
  Card,
  Code,
  EmptyState,
  Heading,
  KeyValue,
  plugin,
  read,
  Row,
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
import type { HostSummary } from './core/provisioner.mjs'
import type { TestScanResult } from './protocol.ts'

const activeTabAtom = atom('bot-guard-tab', 'overview')
const summaryAtom = atom<HostSummary | null>('bot-guard-summary', null)
const loadingAtom = atom('bot-guard-loading', true)
const statusMsgAtom = atom('bot-guard-status-msg', '')
const scanInputAtom = atom('bot-guard-scan-input', '')
const scanResultAtom = atom<TestScanResult | null>('bot-guard-scan-result', null)

async function loadState() {
  set(loadingAtom, true)
  try {
    const next = await plugin.request('guard.getState')
    set(summaryAtom, next)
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

async function handleTestScan() {
  const text = read(scanInputAtom)
  if (!text.trim()) {
    set(scanResultAtom, null)
    return
  }
  try {
    const res = await plugin.request('guard.testScan', { text })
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
  const scanResult = read(scanResultAtom)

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
                    ? `7-Layer DLP & PII Defense Active (v${summary?.version ?? '0.4.0'})`
                    : `In-App Hooks Active (v${summary?.version ?? '0.4.0'}) — Host Integration Off`
              }
            >
              <Text size="xs">
                Engine: {summary?.engine ?? 'js-fallback'} | Scope: {summary?.config.scope ?? 'bots-only'} | PII: {summary?.config.piiStrictness ?? 'strict'} | Blocked: {stats.blocked} | Locked sessions: {stats.lockedSessions}
              </Text>
            </Callout>

            <Card
              title="Host Integration (Opt-In)"
              description={
                hostEnabled || hostInstalled
                  ? 'Multi-agent global hooks, CLI shims, and ~/.orca/bots/* rules are installed.'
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

        <Tab value="audit" label="Audit Log" icon="file-text">
          <Stack gap="sm">
            {recentAudit.length === 0 ? (
              <EmptyState
                title="No audit events yet"
                description="Blocked prompts, sensitive reads, outbound leaks, and Stop gate actions appear here with zero raw secrets."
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
                  { key: 'rules', label: 'Rules' }
                ]}
                rows={recentAudit.map((r, i) => ({
                  key: `${r.timestamp}-${i}`,
                  cells: {
                    when: { type: 'relative', at: r.timestamp },
                    bot: r.botName,
                    decision: r.wouldDecision ? `would-${r.wouldDecision}` : r.decision,
                    layer: r.layer,
                    rules: r.ruleIds.join(', ') || '-'
                  }
                }))}
              />
            )}
          </Stack>
        </Tab>

        <Tab value="scanner" label="Live Scanner" icon="search">
          <Stack gap="sm">
            <Card title="Test Redaction" description="Verify secret & PII detection locally without storing input">
              <Stack gap="xs">
                <Textarea
                  label="Sample text"
                  placeholder="Paste text to test secret/PII detection and redaction..."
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
