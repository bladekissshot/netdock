export type RuleHit = {
  title: string; detail: string
  source?: 'extra' | 'base' | 'app' | 'policy'; target?: string; slot?: number
  index?: number; kind?: string
}
export type RuleFocus = { rule: RuleHit; origin: string; via: string }
export type Route = { kind: 'normal' | 'direct' | 'isp' | 'vpn' | 'unknown'; hops: string[]; bypass: boolean }
export type Flow = {
  app: string; host: string; port: string; network: string; inlet: string
  rule: RuleHit; route: Route; up: number; down: number
}
export type Snapshot = { status: 'running' | 'starting' | 'stopped'; flows: Flow[] }
export type Path = Flow & { key: string; ruleKey: string; exitKey: string; count: number }

export const exits = { normal: '常规代理', isp: '固定 ISP', direct: '直连', vpn: '办公 VPN', unknown: '未知出站' }
export function routeName(route: Route) {
  return route.bypass ? 'ISP 转常规代理' : exits[route.kind]
}

export function groupPaths(flows: Flow[]) {
  const groups = new Map<string, Path>()
  for (const flow of flows) {
    const { app, host, network, port, inlet, route, rule } = flow
    // A rule feeding two different exits must not imply a path between unrelated connections.
    const exitKey = JSON.stringify([route.kind, route.bypass, route.hops])
    // A combined rule reports the individual matched domain or process as its detail.
    const identity = rule.source === 'policy' ? [rule.source,rule.index,rule.title] : rule
    const ruleKey = JSON.stringify([exitKey, identity])
    const key = JSON.stringify([ruleKey, app, host, network, port, inlet, rule.detail])
    const existing = groups.get(key)
    if (existing) {
      existing.count++
      existing.up += flow.up
      existing.down += flow.down
    } else groups.set(key, { ...flow, key, ruleKey, exitKey, count: 1 })
  }
  return [...groups.values()].sort((a,b) => a.exitKey.localeCompare(b.exitKey) ||
    a.ruleKey.localeCompare(b.ruleKey) || a.key.localeCompare(b.key))
}

export type Expansion = { defaultOpen?: boolean; overrides: Map<string,boolean> }
export type Fold = { id: string; expanded: boolean }
type Span = { paths: Path[]; first: number; last: number; fold?: Fold }
export type Viewport = { top:number; bottom:number }

// Keep parents between their own children, including when only part of a long
// branch is in view. Off-screen branches must never stack at the canvas edge.
export function center({first,last}: Pick<Span,'first'|'last'>, viewport: Viewport) {
  const start = Math.max(first,viewport.top)
  const end = Math.min(last,viewport.bottom)
  if (end < start) return last < start ? last : first
  return (start + end) / 2
}
export type SourceNode = Pick<Span, "paths" | "fold"> & { key: string; rule: string; center: number }
export type RuleNode = Span & { key: string; exit: string; grouped: boolean }
export type ExitNode = Span & { key: string; grouped: boolean; family?: Fold }

function partition(paths: Path[], key: (path:Path)=>string) {
  const groups = new Map<string,Path[]>()
  for (const p of paths) {
    const id = key(p)
    const group = groups.get(id)
    if (group) group.push(p)
    else groups.set(id,[p])
  }
  return groups
}

// Each folded node retains every underlying path. Place parents halfway between
// their first and last visible descendants so that branches never cross.
export function layout(paths: Path[], expansion: Expansion, slots = 8) {
  const sources:SourceNode[] = []
  const rules = new Map<string,RuleNode>()
  const routes = new Map<string,ExitNode>()
  const dense = paths.length > slots
  const fold = (id:string, size:number, limit:number):Fold | undefined => size < 2 ? undefined :
    { id, expanded: expansion.overrides.get(id) ?? expansion.defaultOpen ?? size <= limit }

  const families = partition(paths,p=>p.route.kind)
  for (const [kind, members] of families) {
    const exits = partition(members,p=>p.exitKey)
    const family = fold('kind:'+kind, exits.size, dense ? 1 : 2)
    const grouped = !!family && !family.expanded
    const visible = grouped ? new Map([[family.id,members]]) : exits
    for (const [exit, via] of visible) {
      const first = sources.length
      const hits = partition(via,p=>p.ruleKey)
      const branch = grouped ? family : fold('exit:'+exit,hits.size,dense ? Math.min(3,Math.max(1,Math.floor(slots/families.size))) : 3)
      const hidden = !!branch && !branch.expanded
      const shown = hidden ? new Map([[branch.id,via]]) : hits
      for (const [rule, matching] of shown) {
        const start = sources.length
        const leaf = hidden ? branch : fold('rule:'+rule,matching.length,dense ? 1 : 2)
        if (leaf && !leaf.expanded) {
          sources.push({key:leaf.id,rule,paths:matching,center:start,fold:leaf})
        } else {
          for (const path of matching) {
            sources.push({key:path.key,rule,paths:[path],center:sources.length})
          }
        }
        rules.set(rule,{key:rule,exit,paths:matching,first:start,last:sources.length-1,fold:leaf,grouped:hidden})
      }
      routes.set(exit,{key:exit,paths:via,first,last:sources.length-1,fold:branch,grouped,family: grouped ? undefined : family})
    }
  }
  return {sources,rules,routes}
}

export function totals(paths: Path[]) {
  return {
    connections: paths.reduce((n,p)=>n+p.count,0),
    hosts: new Set(paths.map(p=>p.host).filter(Boolean)).size,
    apps: [...new Set(paths.map(p=>p.app || p.inlet))],
    rules: new Set(paths.map(p=>p.ruleKey)).size,
    exits: new Set(paths.map(p=>p.exitKey)).size,
  }
}

type Row = { source: string; index: number; kind: string; value: string; slot: number; target: string; enabled: boolean }
export function matchesHit(row: Row, hit: RuleHit) {
  if (!hit.source) return true
  if (hit.source === 'policy') return row.source==='policy' && row.index===hit.index && row.value===hit.title
  if (row.source !== hit.source || row.target !== hit.target || !row.enabled) return false
  if (hit.index === undefined) return (hit.slot == null || hit.slot === row.slot)
  if (row.index !== hit.index || row.kind !== hit.kind) return false
  if (hit.kind === 'private' || hit.kind === 'fixed') return true
  const label = hit.kind === 'app' ? row.value.split(/[\\/]/).pop() : row.value
  return label === hit.detail
}
