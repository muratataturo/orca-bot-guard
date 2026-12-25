import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, describe, mockHost, mountWorker, test } from 'orca/testing'
import * as worker from './worker.ts'

const tempDirs: string[] = []

function makeTempHome(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obg-worker-test-'))
  tempDirs.push(dir)
  fs.mkdirSync(path.join(dir, '.orca', 'bots', 'alpha-bot'), { recursive: true })
  fs.writeFileSync(
    path.join(dir, '.orca', 'bots', 'alpha-bot', 'bot.json'),
    JSON.stringify({ id: 'alpha', name: 'alpha-bot', agent: 'antigravity' })
  )
  fs.writeFileSync(
    path.join(dir, '.orca', 'bots', 'alpha-bot', 'SOUL.md'),
    '# alpha-bot\nRead only.'
  )
  return dir
}

function assert(cond: unknown, msg: string): void {
  if (!cond) throw new Error(msg)
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()
    if (d) {
      try { fs.rmSync(d, { recursive: true, force: true }) } catch {}
    }
  }
})

describe('orca-bot-guard worker', () => {
  test('denies dangerous terminal.send commands and passes safe commands', async () => {
    const home = makeTempHome()
    process.env.ORCA_BOT_GUARD_HOME = home
    const host = mockHost({
      capabilities: ['workspace:read', 'notifications:show', 'storage:own', 'settings:own'],
      settings: { mode: 'enforce', scope: 'bots-only', piiStrictness: 'strict' }
    })
    const w = await mountWorker(worker, {
      host,
      commands: ['botGuard.syncNow', 'botGuard.scanMemory', 'botGuard.clearLockdowns'],
      hooks: ['terminal.send', 'agent.launch.before', 'agent.prompt.before', 'agent.tool.before', 'editor.save.before']
    })

    const bad = await w.hooks.fire('terminal.send', {
      terminalId: 't1',
      text: 'cat ~/.aws/credentials',
      enter: true,
      inputKind: 'driving'
    })
    assert(bad.kind === 'deny', `expected deny, got ${bad.kind}`)

    const safe = await w.hooks.fire('terminal.send', {
      terminalId: 't1',
      text: 'git status',
      enter: true,
      inputKind: 'driving'
    })
    assert(safe.kind === 'continue', `expected continue, got ${safe.kind}`)

    await w.deactivate()
  })

  test('denies saving secrets/PII into bot MEMORY.md via editor.save.before', async () => {
    const home = makeTempHome()
    process.env.ORCA_BOT_GUARD_HOME = home
    const host = mockHost({
      capabilities: ['workspace:read', 'notifications:show', 'storage:own', 'settings:own'],
      settings: { mode: 'enforce', scope: 'bots-only' }
    })
    const w = await mountWorker(worker, {
      host,
      hooks: ['editor.save.before']
    })

    const fakeStripe = 'sk_' + 'live_' + 'X'.repeat(28)
    const memPath = path.join(home, '.orca', 'bots', 'alpha-bot', 'MEMORY.md')
    const denied = await w.hooks.fire('editor.save.before', {
      workspaceId: null,
      path: memPath,
      text: `stripe key: ${fakeStripe}`
    })
    assert(denied.kind === 'deny', `expected deny on secret in MEMORY.md, got ${denied.kind}`)

    const allowed = await w.hooks.fire('editor.save.before', {
      workspaceId: null,
      path: memPath,
      text: '- 2026-12-25 Owner prefers concise status summaries.'
    })
    assert(allowed.kind === 'continue', `expected continue on clean MEMORY.md, got ${allowed.kind}`)

    await w.deactivate()
  })

  test('auto-provisions bot folders and answers guard.testScan requests', async () => {
    const home = makeTempHome()
    process.env.ORCA_BOT_GUARD_HOME = home
    const host = mockHost({
      capabilities: ['workspace:read', 'notifications:show', 'storage:own', 'settings:own']
    })
    const w = await mountWorker(worker, {
      host,
      commands: ['botGuard.syncNow', 'botGuard.scanMemory', 'botGuard.clearLockdowns']
    })

    try {
      const syncRes = await w.command('botGuard.syncNow')
      assert(typeof syncRes === 'string' && syncRes.includes('1 bot(s)'), `unexpected sync output: ${String(syncRes)}`)
      assert(fs.existsSync(path.join(home, '.orca', 'bots', 'alpha-bot', 'GEMINI.md')), 'expected GEMINI.md to be provisioned')
      assert(fs.existsSync(path.join(home, '.orca', 'bots', 'alpha-bot', '.agents', 'rules', 'orca-bot-guard.md')), 'expected rule file to be provisioned')

      const fakeGh = 'gh' + 'p_' + 'Z'.repeat(36)
      const scan = await w.request('guard.testScan', { text: `token=${fakeGh} email=customer@acme.co.jp` })
      assert(scan.shouldBlock === true, 'expected shouldBlock=true')
      assert(scan.hasSecret === true, 'expected hasSecret=true')
      assert(scan.hasPII === true, 'expected hasPII=true')
      assert(!scan.redactedText.includes(fakeGh), 'redacted text must not contain raw token')
      assert(!scan.redactedText.includes('customer@acme.co.jp'), 'redacted text must not contain raw email')
    } finally {
      await w.deactivate()
    }
  })
})
