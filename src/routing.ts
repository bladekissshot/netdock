import type { Target, Plan } from './singbox'

export type PolicyTarget = Target | 'oc' | 'linked' | 'rules'
export type Routing = { linked: 'normal' | 'isp'; pinIspSites: boolean; allowSwitch:boolean; region:string; rules: PolicyRule[] }
export type PolicyRule = {
  name: string; enabled: boolean; target: PolicyTarget
  process: string[]; processRegex: string[]; ispProcessRegex: string[]
  domain: string[]; suffix: string[]; regex: string[]; cidr: string[]
  inbound: string[]; network: '' | 'tcp' | 'udp'; ports: number[]
  stage: 'early' | 'after' | 'both'; dns: 'inherit' | 'local' | 'exit'
  strict: boolean; sharedDns:boolean; privateDirect: boolean; rejectQuic: boolean; sniff: boolean; sniffRanges:string[]; directMode: boolean
}

export const exitNames = {
  normal: 'Proxy', isp: 'ISP', direct: '直连', oc: 'OC', block: '阻止', linked: '联动出口', rules: '按目标分流',
}

export function resolvedTarget(rule: PolicyRule, routing: Routing) {
  return rule.target === 'linked' ? routing.linked : rule.target
}

export function counts(plan: Plan) {
  const result = {normal:0,isp:0,direct:0,oc:0,block:0,rules:0}
  for (const row of [...plan.apps,...plan.domains,...(plan.baseRules ?? [])]) if (row.enabled) result[row.target]++
  for (const row of plan.routing.rules) if (row.enabled) result[resolvedTarget(row,plan.routing)]++
  return result
}

export function describe(rule: PolicyRule) {
  const processes = rule.process.length + rule.processRegex.length + rule.ispProcessRegex.length
  const domains = rule.domain.length + rule.suffix.length + rule.regex.length
  return [
    processes && (rule.process.length === 1 && processes === 1 ? rule.process[0] : processes+' 个进程条件'),
    domains && (domains===1 ? rule.domain[0] || rule.suffix[0] || '域名正则' : domains+' 个域名条件'),
    rule.cidr.length && rule.cidr.length+' 个网段', rule.inbound.length && rule.inbound.length+' 个入口',
    rule.network.toUpperCase(), rule.ports.join(' / '), rule.strict && '禁止回退',
    rule.target==='linked' && '联动', rule.directMode && '仅直连模式',
  ].filter(Boolean).join(' · ')
}

export function matchesPolicy(rule: PolicyRule, query: string) {
  return [rule.name,...rule.process,...rule.processRegex,...rule.ispProcessRegex,...rule.domain,
    ...rule.suffix,...rule.regex,...rule.cidr,describe(rule)].some(v => v.toLowerCase().includes(query)) ||
    rule.suffix.some(v=>query.endsWith('.'+v))
}
