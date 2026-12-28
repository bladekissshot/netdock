import { invoke } from '@tauri-apps/api/core'

export type CodexAction = 'view' | 'check' | 'api' | 'subscription' | 'cancel'
export type CodexView = {
  mode: 'api' | 'subscription' | 'unknown'
  backup: boolean
  running: boolean
  busy: boolean
  phase: string
  notice: string
  error: string
  verified: boolean
  readOnly: boolean
  cli: boolean
  browser: boolean
  network: boolean
  tools: boolean
  company: boolean | null
  isp: boolean | null
  ispBypass: boolean
  proxy: boolean | null
  cancellable: boolean
}

export function codex(action: CodexAction | 'openChatGPT' | 'openCodex'): Promise<CodexView> {
  return invoke('codex_manage', { action })
}
