import type { HostSummary, UninstallResult } from './core/provisioner.mjs'
import type { GuardFinding } from './core/detector.mjs'
import type { BotPolicy, CustomRule } from './core/policy.mjs'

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

export interface DisableHostResult {
  uninstall: UninstallResult
  state: HostSummary
}

export interface PolicyMutationResult {
  ok: boolean
  error?: string
  rule?: CustomRule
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
    'guard.enableHostIntegration': {
      input?: Record<string, never>
      output: HostSummary
    }
    'guard.uninstallHostIntegration': {
      input?: { preserveAudit?: boolean }
      output: DisableHostResult
    }
    'guard.scanMemory': {
      input?: Record<string, never>
      output: HostSummary
    }
    'guard.clearLockdowns': {
      input?: Record<string, never>
      output: ClearLockdownsResult
    }
    'guard.saveBotPolicy': {
      input: Partial<BotPolicy> & { botName: string }
      output: PolicyMutationResult
    }
    'guard.resetBotPolicy': {
      input: { botName: string }
      output: PolicyMutationResult
    }
    'guard.addCustomRule': {
      input: {
        botName?: string
        kind: 'keyword' | 'regex'
        category: 'secret' | 'pii'
        pattern: string
        label?: string
        caseInsensitive?: boolean
      }
      output: PolicyMutationResult
    }
    'guard.removeCustomRule': {
      input: {
        botName?: string
        ruleId: string
      }
      output: PolicyMutationResult
    }
    'guard.testScan': {
      input: { text: string; botName?: string }
      output: TestScanResult
    }
  }

  interface PluginPanelEvents {
    'guard.stateChanged': HostSummary
  }
}

export {}
