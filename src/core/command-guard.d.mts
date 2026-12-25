import type { GuardConfig } from './state-audit.mjs'

export interface CommandDecision {
  action: 'allow' | 'deny'
  layer: string
  surface: string
  ruleIds: string[]
  reason: string
}

export declare function tokenizeCommand(cmd: string): string[]

export declare function evaluateArgv(
  binary: string,
  argv: string[],
  options?: {
    cwd?: string
    homeDir?: string
    stdinText?: string
    config?: Partial<GuardConfig>
    lockedDown?: boolean
  }
): CommandDecision

export declare function evaluateCommand(
  commandLine: string,
  options?: {
    cwd?: string
    homeDir?: string
    config?: Partial<GuardConfig>
    lockedDown?: boolean
  }
): CommandDecision
