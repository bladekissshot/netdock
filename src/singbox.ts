import { invoke } from '@tauri-apps/api/core'

export type Target = 'normal' | 'isp' | 'direct' | 'block'
export type AppRule = { path: string; target: Target; enabled: boolean }
export type DomainRule = { suffix: string; target: Target; kind: 'suffix' | 'full' | 'keyword' | 'ip' | 'regex'; enabled: boolean }
export type BaseRule = {
  slot: number; value: string; target: Target; enabled: boolean
  kind: DomainRule['kind'] | 'set' | 'private' | 'fixed' | 'udp'
}
export type ArchiveRule = Omit<BaseRule, 'kind' | 'target'> & { kind: string; target: Target | 'custom' }
export type Subscription = {id:string; name:string; url:string; userAgent:string; filter:string; enabled:boolean; count:number}
export type Landing = { id:string; name:string; server:string; port:number; expectedIp:string | null; auth:boolean; primary:boolean; live:boolean }
export type LandingEdit = Pick<Landing,'id'|'name'|'server'|'port'|'expectedIp'> & { username:string; password:string; clearAuth:boolean }
export type LandingAction = 'saveLanding'|'useLanding'|'deleteLanding'
export function landingList(): Promise<{entries:Landing[]; running:Pick<Landing,'server'|'port'> | null}> {
  return invoke('singbox', { action:'landingList', plan:null, group:null })
}
export function changeLanding(action:LandingAction, group:LandingEdit | {id:string}):Promise<BoxView> {
  return invoke('singbox', {action, plan:null, group})
}
export type Plan = {
  node: string; isp: string; ispBypass: boolean; port: number; ispPort: number; tun: boolean
  ipv6Mode: 'auto' | 'native' | 'ipv4'
  systemProxy: boolean; apps: AppRule[]; domains: DomainRule[]; acceptInsecure: boolean
  clearProxy: boolean; routeMode: 'rule' | 'global' | 'direct'; bypass: string
  codexIsp: boolean
  codexApi: boolean
  baseRules: BaseRule[]
}
export type Catalog = {
  nodes: { id: string; name: string; group: string; protocol: string; insecure: boolean }[]
  isp: { id: string; name: string; insecure: boolean }[]
  landings: { id: string; name: string; primary: boolean }[]
  defaultNode: string; groups: string[]
  rules: BaseRule[]
  archives: { name: string; active: boolean; rows: ArchiveRule[] }[]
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
  ipv6: {
    status: 'checking' | 'healthy' | 'suspect' | 'degraded' | 'recovering' | 'unknown' | 'forced'
    noIpv6Route?: boolean; fallback: boolean; streak: number; v4: number; v6: number; at: number
  } | null
  ispSites: string[]
  catalog: Catalog | null; plan: Plan; autoConnect: boolean; active: Plan | null
  version: string; notice: string; sourceFound: boolean; readOnly: boolean; portsBusy: boolean; cancelled?: boolean
  needsRestart: boolean; wininet: boolean; missing: {node:string[]; isp:string[]} | null
}
export type RuleAction = 'apps' | 'domains' | 'baseRules'
export type Action = RuleAction | 'apply' | 'node' | 'isp' | 'ispBypass' | 'routeMode' | 'ipv6Mode' | 'view' | 'import' | 'choose' | 'save' | 'check' | 'start' | 'stop' | 'test' | 'status' | 'folder' | 'reload' | 'refresh' | 'enableStartup' | 'disableStartup' | 'ping'
export async function box(action: Action | 'updateOne' | 'editGroup' | 'editAndRefresh', plan?: Plan, group?: Subscription): Promise<BoxView> {
  return invoke('singbox', { action, plan: plan ?? null, group: group ?? null })
}
export async function subscriptions(): Promise<Subscription[]> {
  return invoke('singbox', { action: 'subscriptions', plan: null, group: null })
}
export async function testLines(landing: string | null, ids: string[]): Promise<(number | null)[]> {
  return invoke('singbox', { action: 'testLines', plan: null, group: { landing, ids } })
}
export async function chooseExe(): Promise<string | null> {
  return invoke('singbox_app_file')
}
