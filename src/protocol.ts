import type { HostSummary } from './core/provisioner.mjs'
import type { GuardFinding } from './core/detector.mjs'

export interface TestScanResult {
  findings: GuardFinding[]
  redactedText: string
  hasSecret: boolean
  hasPII: boolean
  hasExfil: boolean
  hasInjection: boolean
  shouldBlock: boolean
}

export interface ClearLockdownsResult {
  cleared: number
  state: HostSummary
}

declare module 'orca' {
  interface PluginRequests {
    'guard.getState': {
      input?: Record<string, never>
      output: HostSummary
    }
    'guard.syncNow': {
      input?: Record<string, never>
      output: HostSummary
    }
    'guard.scanMemory': {
      input?: Record<string, never>
      output: HostSummary
    }
    'guard.clearLockdowns': {
      input?: Record<string, never>
      output: ClearLockdownsResult
    }
    'guard.testScan': {
      input: { text: string }
      output: TestScanResult
    }
  }

  interface PluginPanelEvents {
    'guard.stateChanged': HostSummary
  }
}

export {}
