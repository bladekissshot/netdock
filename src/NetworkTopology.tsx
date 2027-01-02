import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import {
  ArrowDown, ArrowRight, ArrowUp, ArrowUpRight, ChevronDown, ChevronRight, Globe2, Layers,
  Laptop, ListFilter, Network, Pause, Play, Search, ShieldCheck, Waypoints, X,
} from 'lucide-react'
import { clock } from './model'
import { interval } from './network'
import { macOS } from './platform'
import { exits, groupPaths, layout, center, totals, routeName, type Expansion, type Fold, type Path, type Route, type RuleFocus, type Snapshot } from './topology'
import './topology.css'

type Open = (focus?: RuleFocus) => void


function useTopology(paused: boolean) {
  const [sample, setSample] = useState<Snapshot & { at: number }>()
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    if (paused) return
    let closed = false
    let pending = false
    async function read() {
      if (document.hidden || pending) return
      pending = true
      try {
        const data = await invoke<Snapshot>('singbox', { action: 'topology', plan: null, group: null })
        if (closed) return
        setSample({ ...data, at: Date.now() })
        setFailed(false)
      } catch {
        if (!closed) { setSample(undefined); setFailed(true) }
      } finally { pending = false }
    }
    void read()
    const timer = window.setInterval(read, interval)
    document.addEventListener('visibilitychange', read)
    return () => {
      closed = true
      clearInterval(timer)
      document.removeEventListener('visibilitychange', read)
    }
  }, [paused])
  return { sample, failed }
}

function bytes(n: number) {
  const scale = n >= 1e9 ? 3 : n >= 1e6 ? 2 : n >= 1e3 ? 1 : 0
  return (n / 1000 ** scale).toFixed(scale ? 1 : 0) + ' ' + ['B','KB','MB','GB'][scale]
}

function hops(route: Route) {
  if (route.hops.length) return route.hops.join(' → ')
  if (route.kind === 'direct') return '系统路由'
  if (route.kind === 'vpn') return macOS ? 'VPN 分流路由' : 'OpenConnect'
  return '未报告节点'
}
function origin(path: Path) {
  return [path.app, path.host || '未知目标'].filter(Boolean).join(' → ')
}
const kinds: Record<string,string> = {
  full: '完整域名', suffix: '域名后缀', keyword: '关键词', regex: '正则', ip: 'IP / 网段',
}
function ruleTitle(path: Path) {
  const kind = kinds[path.rule.kind ?? '']
  return kind ? path.rule.title + ' · ' + kind : path.rule.title
}
function focus(path: Path) {
  return { rule: path.rule, origin: origin(path), via: routeName(path.route) + ' · ' + hops(path.route) }
}
function Wire({ from, to, active, kind }: { from: number; to: number; active: boolean; kind: string }) {
  return <path className={'tp-' + kind} data-active={active} vectorEffect="non-scaling-stroke"
    d={'M0 ' + from + ' C48 ' + from + ' 52 ' + to + ' 100 ' + to}/>
}

type Toggle = (fold:Fold)=>void

function FoldButton({ fold, toggle, label }: { fold:Fold; toggle:Toggle; label:string }) {
  const title = (fold.expanded ? '收起' : '展开') + label
  return <button className="tp-toggle" aria-label={title} title={title} aria-expanded={fold.expanded}
    onClick={()=>toggle(fold)}>{fold.expanded ? <ChevronDown/> : <ChevronRight/>}</button>
}

const rowHeight = 68
function visibleSlots() {
  return Math.max(4,Math.floor(Math.min(810,window.innerHeight-335)/rowHeight))
}
function useVisibleRows() {
  const canvas = useRef<HTMLDivElement>(null)
  const [view,setView] = useState({top:0,bottom:Infinity})
  useLayoutEffect(()=>{
    const el = canvas.current!
    function measure() {
      const top = el.scrollTop / rowHeight
      const height = el.clientHeight - el.firstElementChild!.clientHeight
      setView({top,bottom:top+height/rowHeight-1})
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    el.addEventListener('scroll',measure)
    return ()=>{observer.disconnect();el.removeEventListener('scroll',measure)}
  },[])
  return {canvas,view}
}

function Graph({ graph, selected, choose, open, toggle }: {
  graph: ReturnType<typeof layout>; selected?: Path; choose: (path: Path) => void; open: Open; toggle:Toggle
}) {
  const { sources, rules, routes } = graph
  const { canvas, view:viewport } = useVisibleRows()
  const near = (n:number)=>n>=viewport.top-1 && n<=viewport.bottom+1
  const position = (node:{first:number;last:number})=>center(node,viewport)
  const pos = (index: number) => ({ top: (index + .5) / sources.length * 100 + '%' })
  const view = '0 0 100 ' + sources.length * 100
  const y = (index: number) => (index + .5) * 100
  return <div className="tp-canvas" ref={canvas}>
    <div className="tp-columns">
      <span><Laptop/>应用 / 访问目标</span><span><ListFilter/>命中规则</span><span><Waypoints/>出网链路</span>
    </div>
    <div className="tp-map" style={{ height: sources.length * rowHeight }}>
      <div className="tp-column">
        {sources.map(({key,paths,center,fold}) => {
          const p = paths[0]
          const {connections,apps,hosts} = totals(paths)
          const summary = apps.length === 1 ? apps[0] : apps.length+' 个来源'
          const preview = apps.length === 1 ? paths.slice(0,3).map(p=>p.host).filter(Boolean) : apps.slice(0,3)
          return <button key={key} style={pos(center)} className={'tp-card tp-source tp-'+p.route.kind}
            aria-pressed={fold ? undefined : selected?.key===key} aria-expanded={fold?.expanded}
            onClick={()=>fold ? toggle(fold) : choose(p)}
            title={fold ? '展开 '+paths.length+' 条路径 · '+preview.join('、') : origin(p)}>
            <span className="tp-symbol">{fold ? <Layers/> : p.app ? <Laptop/> : <Globe2/>}</span>
            <span className="tp-copy">
              <b>{fold ? summary+' · '+(hosts ? hosts+' 个目标' : paths.length+' 条路径') : p.host || '未知目标'}</b>
              <small>{fold ? preview.join('、') || '查看访问目标' : (p.app || p.inlet)+' · '+p.network+' '+p.port}</small>
            </span>
            <span className="tp-count" title={connections+' 条连接'}>{connections}</span>
            {fold && <ChevronRight size={15}/>}
          </button>
        })}
      </div>
      <svg viewBox={view} preserveAspectRatio="none" aria-hidden="true">
        {sources.filter(s=>near(s.center)).map(s => <Wire key={s.key} from={y(s.center)} to={y(position(rules.get(s.rule)!))}
          active={s.key===selected?.key} kind={s.paths[0].route.kind}/>)}
      </svg>
      <div className="tp-column">
        {[...rules.values()].map(node => {
          const {key,paths,grouped,fold} = node
          const p = paths[0]
          const active = selected?.ruleKey===key
          const detail = grouped ? [...new Set(paths.map(ruleTitle))].join('、') : p.rule.source==='policy' && paths.length>1 ?
            paths.length+' 条路径' : p.rule.detail
          return <div key={key} style={pos(position(node))} className={'tp-card tp-rule tp-'+p.route.kind} data-active={active}>
            {grouped && fold ? <button className="tp-action" onClick={()=>toggle(fold)} aria-expanded={false}
              title={'展开规则 · '+detail}>
              <span className="tp-copy"><b>{totals(paths).rules} 条命中规则</b><small>{detail}</small></span>
              <ChevronRight size={16}/>
            </button> : <>
              {fold && <FoldButton fold={fold} toggle={toggle} label={ruleTitle(p)+' 的 '+paths.length+' 条路径'}/>}
              <button className="tp-action" title={'查看规则 · '+detail} onClick={()=>open(focus(active ? selected : p))}>
                <span className="tp-copy"><b>{ruleTitle(p)}</b><small>{detail}</small></span>
                <ArrowUpRight size={15}/>
              </button>
            </>}
          </div>
        })}
      </div>
      <svg viewBox={view} preserveAspectRatio="none" aria-hidden="true">
        {[...rules.values()].filter(r=>near(position(r))).map(r => <Wire key={r.key} from={y(position(r))} to={y(position(routes.get(r.exit)!))}
          active={r.key===selected?.ruleKey} kind={r.paths[0].route.kind}/>)}
      </svg>
      <div className="tp-column">
        {[...routes.values()].map(node => {
          const {key,paths,fold,grouped,family} = node
          const p = paths[0]
          const {connections,exits:chains} = totals(paths)
          const name = grouped ? exits[p.route.kind]+' · '+chains+' 条链路' : routeName(p.route)
          const info = grouped ? [...new Set(paths.map(p=>hops(p.route)))].join('、') : hops(p.route)
          const action = fold ?? family
          const leaf = rules.get(p.ruleKey)?.fold
          return <div key={key} style={pos(position(node))} className={'tp-card tp-exit tp-'+p.route.kind}
            data-active={key===selected?.exitKey}>
            {family && fold && <FoldButton fold={family} toggle={toggle} label={name+'的全部链路'}/>}
            <button className="tp-action" title={action ? (action.expanded?'收起':'展开')+' · '+info : info}
              aria-expanded={action?.expanded} onClick={()=>action ? toggle(action) : leaf && !leaf.expanded ? toggle(leaf) : choose(p)}>
              <span className="tp-symbol">{p.route.kind==='vpn' ? <ShieldCheck/> : <Globe2/>}</span>
              <span className="tp-copy"><b>{name}</b><small>{info}</small></span>
              <span className="tp-count" title={connections+' 条连接'}>{connections}</span>
              {action && (action.expanded ? <ChevronDown size={15}/> : <ChevronRight size={15}/>)}
            </button>
          </div>
        })}
      </div>
    </div>
  </div>
}

function Details({ path, open, close }: { path: Path; open: Open; close:()=>void }) {
  return <div className={'tp-detail tp-' + path.route.kind}>
    <button className="icon" aria-label="关闭详情" onClick={close}><X size={15}/></button>
    <div className="tp-track">
      <b>{origin(path)}</b><ArrowRight/><span>{path.inlet}</span><ArrowRight/>
      <button onClick={() => open(focus(path))}>{ruleTitle(path)} · {path.rule.detail}<ArrowUpRight/></button>
      <ArrowRight/><b>{routeName(path.route)} · {hops(path.route)}</b>
    </div>
    <div className="tp-stats">
      <span>{path.network} {path.port}</span><span>{path.count} 条连接</span>
      <span><ArrowDown/> {bytes(path.down)}</span><span><ArrowUp/> {bytes(path.up)}</span>
      <small>连接累计流量</small>
    </div>
  </div>
}

export function Topology({ open }: { open: Open }) {
  const [paused, setPaused] = useState(false)
  const { sample, failed } = useTopology(paused)
  const [search,setSearch] = useState('')
  const [filter,setFilter] = useState('')
  const [expansion,setExpansion] = useState<Expansion>({overrides:new Map()})
  const [key,setKey] = useState('')
  const paths = useMemo(() => groupPaths(sample?.flows ?? []), [sample])
  const query = search.trim().toLowerCase()
  const matching = paths.filter(p => (!filter || p.route.kind === filter) && (!query ||
    [p.app,p.host,p.network,p.port,p.inlet,ruleTitle(p),p.rule.detail,routeName(p.route),...p.route.hops]
      .some(text => text.toLowerCase().includes(query))))
  const [slots,setSlots] = useState(visibleSlots)
  useEffect(()=>{
    const resize = ()=>setSlots(visibleSlots())
    window.addEventListener('resize',resize)
    return ()=>window.removeEventListener('resize',resize)
  },[])
  const graph = layout(matching, expansion, slots)
  const selected = graph.sources.find(s=>s.key===key)?.paths[0]
  const expandable = matching.length > 1 && new Set(matching.map(p=>p.route.kind)).size < matching.length
  const folded = graph.sources.length < matching.length
  function toggle(fold: Fold) {
    setExpansion(prev=>({ ...prev, overrides:new Map(prev.overrides).set(fold.id,!fold.expanded) }))
  }
  function resetSelection() { setKey('') }
  function choose(p: Path) {setKey(prev=>prev===p.key?'':p.key)}
  const running = sample?.status === 'running'
  const available = running && paths.length > 0
  return <>
    <section className="panel tp">
      <div className="tp-bar">
        <h2>活跃连接 <span>{running ? sample.flows.length : '—'}</span></h2>
        {running && <small className="tp-live" data-paused={paused}>{paused ? '已暂停' : '实时'} · {clock(sample.at)}</small>}
        <div className="tp-spacer"/>
        {available && <label className="tp-search"><Search size={15}/>
          <input value={search} aria-label="搜索连接" placeholder="应用、域名、规则或节点" autoComplete="off" spellCheck={false}
            onChange={e => { setSearch(e.target.value); resetSelection() }}/>
          {search && <button aria-label="清空搜索" onClick={() => { setSearch(''); resetSelection() }}><X size={15}/></button>}
        </label>}
        {running && <button className="secondary" onClick={() => setPaused(!paused)}>
          {paused ? <Play size={14}/> : <Pause size={14}/>}{paused ? '继续' : '暂停'}
        </button>}
      </div>
      {available && <div className="tp-filters">
        {['',...Object.keys(exits)].map(id => {
          const count = paths.reduce((n,p) => !id || p.route.kind === id ? n + p.count : n, 0)
          if (id && !count && filter !== id) return null
          return <button key={id} className={'tp-' + id} aria-pressed={filter === id} onClick={() => {setFilter(id); resetSelection()}}>
            {id && <i/>}{id ? exits[id as Route['kind']] : '全部'} <span>{count}</span>
          </button>
        })}
        {expandable && <button className="tp-expand" onClick={()=>{
          setExpansion({defaultOpen:folded,overrides:new Map()})
          resetSelection()
        }}>{folded?'全部展开':'全部收起'}{folded?<ChevronRight size={14}/>:<ChevronDown size={14}/>}</button>}
      </div>}
      {matching.length ? <Graph graph={graph} selected={selected} open={open} choose={choose} toggle={toggle}/> :
        <div className="tp-empty">
          <Network size={36}/>
          <h2>{failed ? '暂时无法读取托管连接' : !sample ? '正在读取连接…' :
            sample.status === 'starting' ? 'sing-box 正在启动' : !running ? 'sing-box 尚未运行' :
            available ? '没有符合条件的连接' : '暂无活跃连接'}</h2>
          <p>{failed ? '将自动重试。也可以前往应用中心检查托管状态。' : available ? '试试其他搜索词或出站类型。' :
            '仅显示经过托管 sing-box 的连接。访问网站或使用应用后，可在这里追踪出网路径。'}</p>
          {available ? <button className="link" onClick={() => {setFilter(''); setSearch(''); resetSelection()}}>重置筛选</button> :
            (failed || sample?.status === 'stopped') && <button className="secondary" onClick={() => open()}>前往 sing-box<ChevronRight size={15}/></button>}
        </div>}
      {selected && <Details path={selected} open={open} close={resetSelection}/>}
      {matching.length>0 && <div className="tp-foot">
        <small>托管流量 · 点击分组展开，点击规则跳转</small>
        <span>{matching.length} 条路径 · {totals(matching).connections} 条连接</span>
      </div>}
    </section>
  </>
}
