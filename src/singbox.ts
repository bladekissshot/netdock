import { invoke } from '@tauri-apps/api/core'

export type Target = 'normal' | 'isp' | 'direct' | 'block'
export type AppRule = { path: string; target: Target }
export type DomainRule = { suffix: string; target: Target; kind: 'suffix' | 'full' | 'keyword' | 'ip' | 'regex'; enabled: boolean }
export type Subscription = {id:string; name:string; url:string; userAgent:string; filter:string; enabled:boolean; count:number}
export type Plan = {
  node: string; isp: string; port: number; ispPort: number; tun: boolean
  systemProxy: boolean; apps: AppRule[]; domains: DomainRule[]; acceptInsecure: boolean
  clearProxy: boolean; routeMode: 'rule' | 'global' | 'direct'; bypass: string
  codexIsp: boolean
}
export type Catalog = {
  nodes: { id: string; name: string; group: string; protocol: string; insecure: boolean }[]
  isp: { id: string; name: string; insecure: boolean }[]
  defaultNode: string; groups: string[]
  rules: { target: string; kind: string; values: string[] }[]
  routes: number; ruleCount: number; apps: string[]
}
export type BoxSummary = {
  running: boolean; starting: boolean; startupError: boolean
  google: { ping: boolean; httpsMs: number | null; at: number } | null
}
export function boxSummary(): Promise<BoxSummary | null> {
  return invoke('singbox', {action: 'summary', plan: null, group: null})
}
export type BoxView = BoxSummary & {
  catalog: Catalog | null; plan: Plan; autoConnect: boolean; active: Plan | null
  version: string; notice: string; sourceFound: boolean; readOnly: boolean; portsBusy: boolean; cancelled?: boolean
  needsRestart: boolean
}
export type Action = 'view' | 'import' | 'choose' | 'save' | 'check' | 'start' | 'stop' | 'test' | 'status' | 'folder' | 'reload' | 'refresh' | 'enableStartup' | 'disableStartup' | 'ping'
export async function box(action: Action | 'updateOne' | 'editGroup' | 'editAndRefresh', plan?: Plan, group?: Subscription): Promise<BoxView> {
  return invoke('singbox', { action, plan: plan ?? null, group: group ?? null })
}
export async function subscriptions(): Promise<Subscription[]> {
  return invoke('singbox', { action: 'subscriptions', plan: null, group: null })
}
export async function chooseExe(): Promise<string | null> {
  return invoke('singbox_app_file')
}
