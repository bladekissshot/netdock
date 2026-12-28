import { macOS } from './platform'
import { useEffect, useRef, useState } from 'react'
import { Activity, ArrowUp, Check, ChevronRight, CircleAlert, FileCheck2, FolderOpen, Globe2, Import, Network, Play, Plus, RefreshCw, Search, ShieldAlert, Square, Trash2 } from 'lucide-react'
import { box, chooseExe, changeLanding, type Action, type RuleAction, type BoxView, type Catalog, type Subscription, type Plan, type Target, type LandingAction, type LandingEdit } from './singbox'
import { TestLine, TestBatch, useLineTests, type LineTests } from './LineTests'
import { LandingPanel } from './LandingPanel'
import { SubscriptionPanel } from './SubscriptionPanel'
import { RouteRules, RuleDialog, RuleSwitch } from './RouteRules'
import { Mark } from './Mark'
import { clock } from './model'
import './singbox.css'

const targets: Record<Target, string> = { normal: '机场', isp: '固定 ISP', direct: '直连', block: '阻止' }
const panels = { overview: '分流概览', apps: '应用白名单', rules: '路由规则', nodes: '节点', subs: '订阅', settings: '高级' }
type Panel = keyof typeof panels
type Lane = 'normal' | 'isp'
type Confirm = 'apply' | 'node' | 'isp' | 'start' | 'stop' | 'choose' | 'import' | 'refresh' | 'reload'
type Update = (change: Partial<Plan>) => void
function isRuleAction(action: string | null): action is RuleAction {
  return action === 'domains' || action === 'baseRules' || action === 'apps'
}
function restartReason(view: BoxView, plan: Plan) {
  const active = view.active
  if (!active) return ''
  if (plan.port !== active.port || plan.ispPort !== active.ispPort) return '监听端口变更'
  if (plan.tun !== active.tun) return 'TUN 网卡变更'
  if (plan.codexApi !== active.codexApi || plan.codexIsp !== active.codexIsp) return 'Codex 接入策略变更'
  if (!macOS && plan.tun && plan.systemProxy && !view.wininet) return '需新增系统代理入口'
  if (view.missing?.node.includes(plan.node) || view.missing?.isp.includes(plan.isp)) return '所选线路新增或参数已变更'
  return ''
}
const actions: Record<Action, string> = {
  ispBypass: '切换 ISP 熔断状态',
  apply: '应用设置', node: '切换机场节点', isp: '切换 ISP 线路', routeMode: '切换路由模式', ipv6Mode: '切换 IPv6 模式',
  domains: '更新优先规则', baseRules: '更新基础规则', apps: '更新应用规则',
  enableStartup: '开启自动连接', disableStartup: '关闭自动连接', ping: '探测 Google',
  view: '读取本机状态', status: '刷新状态', import: '读取本机配置', choose: '选择配置来源',
  start: '启动代理', stop: '停止代理', check: '校验配置', test: '测试两条入口', save: '保存方案',
  folder: '打开配置目录', reload: '从磁盘重新加载', refresh: '更新订阅',
}
const complete: Partial<Record<Action, string>> = {
  ispBypass: 'ISP 熔断状态已更新',
  apply: '设置已应用', node: '机场节点已更新', isp: 'ISP 线路已更新', routeMode:'路由模式已更新', ipv6Mode:'IPv6 模式已更新',
  enableStartup: '已开启启动时自动连接', disableStartup: '已关闭启动时自动连接',
  import: '已读取本机配置', choose: '已读取所选配置', save: '已保存方案',
  start: '已启动托管代理', stop: '已停止托管代理', check: '配置校验完成', test: '入口测试完成',
  reload: '已重新加载磁盘配置', refresh: '订阅更新完成',
}

const ipv6Modes = { auto: '自动检测', native: '原生双栈', ipv4: '双栈域名仅用 IPv4' }
function Ipv6Status({ health }: { health: NonNullable<BoxView['ipv6']> }) {
  const label = {
    checking: 'IPv6 检测中', healthy: 'IPv6 正常', suspect: 'IPv6 异常 · 复核中 ' + health.streak + '/3',
    degraded: health.noIpv6Route ? '当前网络无 IPv6 默认路由' : 'IPv6 异常', recovering: 'IPv6 恢复确认中 ' + health.streak + '/2',
    unknown: 'IPv6 检测结果不足', forced: '手动模式',
  }[health.status]
  return <div className={'sb-ipv6' + (health.fallback ? ' fallback' : '')} role="status">
    <Network size={15}/><strong>{label}{health.fallback && ' · 双栈域名优先 IPv4'}</strong>
    {health.at > 0 && <><span>直连成功　IPv4 {health.v4}/3　IPv6 {health.v6}/3</span><time>{clock(health.at)}</time></>}
  </div>
}

function selection(catalog: Catalog, plan: Plan) {
  const node = catalog.nodes.find(n => n.id === (plan.node || catalog.defaultNode))
  const isp = catalog.isp.find(n => n.id === plan.isp)
  return {
    normal: node?.name || '请选机场节点',
    isp: plan.isp ? isp?.name || '请选择前置线路' : '自动优选',
    insecure: node?.insecure || (plan.isp ? isp?.insecure : catalog.isp.some(n => n.insecure)),
  }
}

function validation(plan: Plan) {
  if (![plan.port, plan.ispPort].every(p => Number.isInteger(p) && p > 0 && p <= 65535))
    return '请在高级设置中填写 1 至 65535 之间的端口。'
  if (plan.port === plan.ispPort) return '常规入口和 ISP 入口不能使用同一个端口。'
  if (plan.tun && !plan.apps.length) return '启用应用 TUN 时，至少需要添加一条进程规则。'
  if (plan.apps.some(rule => !rule.path.trim())) return '请填写应用白名单中的空白进程，或删除该行。'
  if (plan.apps.some(rule => /(^|[\\/])steam(webhelper|service)?\.exe$/i.test(rule.path.trim())))
    return 'Steam 已内置分流。请删除重复的进程规则，保留下载直连。'
  if (plan.domains.some(rule => !rule.suffix.trim())) return '请填写域名分流中的空白域名，或删除该行。'
  return ''
}

const modes = {rule:'规则分流', global:'全局代理', direct:'全局直连'}
function proxyMode(plan: Plan) {
  return plan.systemProxy ? '自动配置系统代理' : plan.clearProxy ? '清除系统代理' : '不改变系统代理'
}
function Modes({ draft, update, open }: {draft:Plan;update:Update;open:(panel:Panel)=>void}) {
  return <div className="sb-modes">
    <label>系统代理
      <select value={draft.systemProxy ? 'auto' : draft.clearProxy ? 'clear' : 'none'}
        onChange={e => update({ systemProxy:e.target.value === 'auto', clearProxy:e.target.value === 'clear' })}>
        <option value="auto">自动配置系统代理</option>
        <option value="none">不改变系统代理</option>
        <option value="clear">清除系统代理</option>
      </select>
    </label>
    <label>{draft.tun ? '常规入口模式' : '路由模式'}
      <select value={draft.routeMode} onChange={e => update({routeMode:e.target.value as Plan['routeMode']})}>
        {Object.entries(modes).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
    </label>
    <button className="link" onClick={() => open('apps')}>TUN {draft.tun ? '白名单' : '关闭'}<ChevronRight size={13}/></button>
  </div>
}

function Overview({draft, catalog, sites, update, open}:{
  draft:Plan; catalog:Catalog; sites:string[]; update:Update; open:(panel:Panel)=>void
}) {
  const [add,setAdd] = useState(false)
  const selected = selection(catalog,draft)
  const pinned = draft.domains.filter(r=>r.enabled && r.target==='isp' && ['full','suffix'].includes(r.kind))
  const personal = pinned.filter(r=>!sites.some(d=>r.suffix===d || r.suffix.endsWith('.'+d)))
  const rows = [
    ['isp','账号网站',draft.ispBypass ? '机场 Proxy' : '固定 ISP','ChatGPT、Gemini、漫画柜','rules'],
    ['proxy','普通外网','机场 Proxy',selected.normal,'nodes'],
    ['direct','中国大陆','直连','大陆域名和 IP','rules'],
    ['office','公司网络',macOS ? 'VPN' : 'OpenConnect',macOS ? '跟随 VPN 分流路由' : '跟随 OC 路由','settings'],
  ] as const
  return <div className="sb-overview">
    <div className="sb-row"><h3>浏览器分流</h3>
      <button className="link" onClick={()=>open('settings')}>{draft.tun ? '白名单模式' : proxyMode(draft)}<ChevronRight size={14}/></button>
    </div>
    {!draft.tun && <div className="sb-message">应用白名单已关闭。{draft.systemProxy ? '系统代理按'+modes[draft.routeMode]+'运行。' : '仅显式代理生效。'}</div>}
    <div className="sb-policy">
      {rows.map(([key,label,exit,detail,panel])=><button key={key} className={'sb-policy-row sb-via-'+key} onClick={()=>open(panel)}>
        <span>{label}</span><b>{exit}</b><small title={detail}>{detail}</small><ChevronRight size={15}/>
      </button>)}
    </div>
    <div className="sb-row sb-section"><h3>固定 ISP 网站</h3>
      <button className="link" onClick={()=>setAdd(true)}><Plus size={15}/>添加网站</button>
    </div>
    <div className="sb-tags">
      {['chatgpt.com','gemini.google.com','manhuagui.com'].map(s=><span key={s}>{s}</span>)}
      {personal.map(d=><button key={d.kind+d.suffix} title="编辑路由规则" onClick={()=>open('rules')}>{d.suffix}</button>)}
    </div>
    <details className="sb-site-list"><summary>查看全部域名 · {sites.length+pinned.length}</summary>
      <div className="sb-tags">{sites.map(s=><span key={s}>{s}</span>)}
        {pinned.map(d=><button key={d.kind+d.suffix} onClick={()=>open('rules')}>{d.suffix} · {d.kind==='full'?'完整':'后缀'}</button>)}
      </div>
    </details>
    <div className="sb-row sb-section"><h3>应用白名单</h3>
      <button className="link" onClick={()=>open('apps')}>{draft.tun ? draft.apps.length+' 条规则' : '未开启'}<ChevronRight size={14}/></button>
    </div>
    {draft.tun && <div className="sb-app-summary">
      {draft.codexIsp ? <span>Codex 订阅 · Skydive <b>{draft.ispBypass ? '机场 Proxy' : '固定 ISP'}</b></span> : draft.codexApi ? <span>Codex 公司 API <b>OC / Proxy</b></span> : null}
      <SteamPolicy/>
      <span>未选中应用 <b>直连</b></span>
    </div>}
    {add && <RuleDialog ispSite close={()=>setAdd(false)} accept={batch=>{
      const keys = new Set(draft.domains.filter(d=>d.enabled).map(d=>d.kind+' '+d.suffix))
      for (const d of batch) {
        const key=d.kind+' '+d.suffix
        if (sites.some(s=>s===d.suffix || d.suffix.endsWith('.'+s))) throw new Error(d.suffix+' 已使用固定 ISP')
        if (keys.has(key)) throw new Error(d.suffix+' 已有规则，请在路由规则中编辑')
        keys.add(key)
      }
      update({domains:[...batch,...draft.domains]})
      setAdd(false)
    }}/>}
  </div>
}

function Routes({ catalog, draft, update, running, missing, create, refresh, tests }: {
  catalog: Catalog; draft: Plan; update: Update; running: Plan | null; missing:BoxView['missing']; create:()=>void; refresh:()=>void
  tests: LineTests
}) {
  const [lane, setLane] = useState<Lane>('normal')
  const [search, setSearch] = useState('')
  const [group, setGroup] = useState('')
  const list = useRef<HTMLDivElement>(null)
  const current = selection(catalog, draft)
  const normal = lane === 'normal'
  const primary = catalog.landings[0]
  const landing = normal ? null : primary.id
  const nodes: Array<Catalog['isp'][number] & { group?: string; protocol?: string }> = normal ? catalog.nodes : catalog.isp
  const chosen = normal ? draft.node || catalog.defaultNode : draft.isp
  const active = running && (normal ? running.node || catalog.defaultNode : running.ispBypass ? null : running.isp)
  const cold = new Set(running ? missing?.[normal?'node':'isp'] : [])
  function state(id:string) {
    if (cold.has(id)) return '需重启'
    return id === active ? '使用中' : id === chosen ? '已选' : ''
  }
  const query = search.trim().toLowerCase()
  const results = nodes.filter(n => (!group || n.group === group)
    && [n.name, n.protocol, n.group].join(' ').toLowerCase().includes(query))
  function change(id: string) {
    if ((normal ? draft.node : draft.isp) === id && (!running || (normal ? running.node : running.isp) === id)) return
    update({ ...(normal ? { node: id } : { isp: id }), acceptInsecure: false })
  }
  useEffect(() => { if (list.current) list.current.scrollTop = 0 }, [lane, query, group])
  return <>
    <div className="sb-tools">
      <label className="sb-search"><Search size={15}/><input type="search" aria-label="搜索服务器" placeholder="搜索服务器、协议、分组" value={search} onChange={e => setSearch(e.target.value)}/></label>
      <button className="secondary" onClick={create}><Plus size={15}/>添加订阅</button>
      <button className="secondary" onClick={refresh}><RefreshCw size={14}/>更新全部订阅</button>
    </div>
    <div className="sb-lanes">
      {(['normal', 'isp'] as const).map(id => <div className="sb-lane" key={id}><button aria-pressed={lane === id}
        onClick={() => { setLane(id); setSearch(''); setGroup('') }}>
        <span>{id === 'normal' ? <Globe2 size={15}/> : <Network size={15}/>}
          {id === 'normal' ? 'Proxy · 机场节点' : 'ISP · 前置节点'}<ChevronRight size={14}/></span>
        <b title={current[id]}>{current[id]}</b>
      </button>
      <TestLine tests={tests} landing={id==='normal' ? null : primary.id}
        id={id==='normal' ? draft.node || catalog.defaultNode : draft.isp}
        name={current[id]} label={id==='normal' ? '测试 Proxy' : '测试 ISP'}/>
      </div>)}
    </div>
    {normal ? <div className="sb-group-strip">
      {['', ...catalog.groups].map((name,i) => <button key={i} title={name || '全部服务器'} aria-pressed={group === name}
        onClick={() => setGroup(name)}><span>{name || '全部'}</span><small>{name ? nodes.filter(n=>n.group===name).length : nodes.length}</small></button>)}
    </div> : <small>测试完整链路 · 前置节点 → {primary.name}，可在「订阅」中单独测试和切换落地。</small>}
    <TestBatch tests={tests} landing={landing} ids={results.map(n => n.id)}/>
    <div className="sb-list" ref={list} role="group" aria-label={normal ? '机场服务器' : 'ISP 前置线路'}>
      <div className="sb-node-row sb-colhead"><div className="sb-node"><span>#</span><span>服务器别名</span><span>{normal ? '协议' : '类型'}</span><span>{normal ? '订阅分组' : '落地'}</span><span>状态</span></div><span>连通性</span></div>
      {!normal && <div className="sb-node-row"><button className="sb-node" aria-pressed={!chosen} onClick={() => change('')}>
        <Activity size={16} className="blue"/><b>自动优选</b><small>自动测速</small><small title={primary.name}>{primary.name}</small>
        <small>{state('')}</small>
      </button><TestLine tests={tests} landing={landing} id="" name="自动优选"/></div>}
      {results.map((n,i) => <div className="sb-node-row" key={n.id}><button className="sb-node" aria-pressed={n.id === chosen} onClick={() => change(n.id)}>
        {n.id === chosen ? <Check size={15}/> : <small>{i+1}</small>}
        <b title={n.name}>{n.name}</b><small>{n.protocol ?? '代理链'}</small>
        <small title={n.group ?? primary.name}>{n.group ?? primary.name}</small>
        <small className="sb-state">{n.insecure && <span title="此线路跳过证书验证"><ShieldAlert size={13}/></span>}
          {state(n.id)}</small>
      </button><TestLine tests={tests} landing={landing} id={n.id} name={n.name}/></div>)}
      {!results.length && <p className="sb-none">没有匹配的服务器，请检查筛选或更新订阅。</p>}
    </div>
    <div className="sb-row sb-help"><small>共 {results.length} 条{running && ' · 点击切换，新连接生效'}</small>
      {normal && draft.node && <button className="link" onClick={() => change('')}>恢复默认节点</button>}
    </div>
  </>
}

function SteamPolicy() {
  return <span>Steam <b>商店、社区、好友走 Proxy · 下载直连</b></span>
}

function AppRules({ draft, update, pick }: {draft: Plan; update: Update; pick: () => void}) {
  const items = draft.apps
  const [editing, setEditing] = useState<number>()
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    if (editing === undefined) return
    const el = dialog.current!
    el.showModal()
    return () => el.close()
  }, [editing])
  return <div className="sb-editor">
    <div className="sb-row">
      <h3>应用进程 · {items.length}</h3>
      <button className="link" onClick={pick}><FolderOpen size={15}/>{macOS ? '选择应用' : '选择 EXE'}</button>
      <button className="secondary" onClick={() => setEditing(items.length)}><Plus size={15}/>添加进程</button>
    </div>
    {editing !== undefined && <dialog ref={dialog} className="sb-dialog sb-rule-form" onCancel={()=>setEditing(undefined)}>
      <h2>{items[editing] ? '编辑进程' : '添加进程'}</h2>
      <form onSubmit={e=>{
        e.preventDefault()
        const data = new FormData(e.currentTarget)
        const path = String(data.get('path')).trim()
        const target = data.get('target') as Target
        const apps = items.slice()
        apps[editing] = {path, target, enabled:items[editing]?.enabled ?? true}
        update({apps})
        setEditing(undefined)
      }}>
        <label>进程名或完整路径<input autoFocus required name="path" placeholder={macOS ? '进程名、.app 或完整路径' : 'example.exe'} defaultValue={items[editing]?.path}/></label>
        <label>出站<select name="target" defaultValue={items[editing]?.target ?? 'normal'}>
          {Object.entries(targets).map(([id,name])=><option key={id} value={id}>{name}</option>)}
        </select></label>
        <div className="sb-row"><button type="button" className="secondary" onClick={()=>setEditing(undefined)}>取消</button>
          <button type="submit" className="primary">确认</button></div>
      </form>
    </dialog>}
    {items.map(({ path, target, enabled }, i) => (draft.codexIsp || draft.codexApi) && /^(codex|chatgpt)\.exe$/i.test(path)
      ? <div key={i} className="sb-managed-app"><b>{path}</b><span>跟随 Codex</span><b>{targets[target]}</b></div>
      : <div className="sb-edit-line" key={i}>
      <RuleSwitch enabled={enabled} label={'启用进程 '+path} toggle={()=>update({apps:items.map((a,j)=>i===j?{...a,enabled:!enabled}:a)})}/>
      <button className="sb-path" title={'编辑进程 '+path} onClick={()=>setEditing(i)}><span>{path}</span></button>
      <select aria-label={'第 '+(i+1)+' 条规则的出口'} value={target}
        onChange={e => update({apps:items.map((a,j)=>i===j?{...a,target:e.target.value as Target}:a)})}>
        {Object.entries(targets).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
      <button className="icon" title="上移" disabled={i===0 || ((draft.codexIsp || draft.codexApi) && i===2)} onClick={() => {
        const next = items.slice()
        next.splice(i-1,0,...next.splice(i,1))
        update({apps:next})
      }}><ArrowUp size={15}/></button>
      <button className="icon" title="删除" onClick={() => update({apps:items.filter((_,j)=>i!==j)})}><Trash2 size={15}/></button>
    </div>)}
    {macOS && <p>选择 .app 可匹配包内进程。进程名或路径末尾的 * 匹配同一目录下的名称前缀。</p>}
  </div>
}

function SystemProxy({draft,update}:{draft:Plan;update:Update}){
  const exceptions = draft.bypass.split(/[;；,，\r\n]/).filter(s=>s.trim()).length
  return <div className="sb-proxy">
    <div className="sb-editor">
      <div className="sb-row"><h3>绕过系统代理的地址 · {exceptions}</h3>
        <button className="link" onClick={()=>{
          const items = draft.bypass.split(/[;；,，\r\n]/).map(s=>s.trim()).filter(Boolean)
          update({bypass:[...new Set([...items, 'localhost','127.*','[::1]','10.*','192.168.*',...Array.from({length:16},(_,i)=>'172.'+(i+16)+'.*'),'<local>'])].join(';')})
        }}>补齐本机和局域网</button>
      </div>
      <textarea aria-label="绕过系统代理的地址" rows={7} spellCheck={false}
        placeholder="localhost;127.*;*.example.com;example.com" value={draft.bypass}
        onChange={e=>update({bypass:e.target.value})}/>
    </div>
  </div>
}

function Toggle({ label, enabled, change }: { label: string; enabled: boolean; change: (enabled: boolean) => void }) {
  return <button className="sb-toggle" role="switch" aria-checked={enabled} onClick={() => change(!enabled)}>
    {label}<span className="switch"/>
  </button>
}

function Source({ found, request }: { found: boolean; request: (action: 'import' | 'choose') => void }) {
  return <div className="sb-source">
    <h3><Import size={16}/>{found ? '读取本机订阅与规则' : '选择本机配置来源'}</h3>
    {macOS ? <p>选择包含 profile.json、plan.json 和 assets 的 NetDock 目录，或兼容的 v2rayN 数据目录。系统代理和 TUN 默认关闭。</p>
      : <p>从已有的 v2rayN 安装中读取订阅、节点、代理链和当前路由方案。保留原文件和正在运行的客户端。</p>}
    {macOS && found && <p>本机导入会读取 v2rayN 和相邻 LocalProxyRouting 目录中的 iproyal.json、Office-Residential-Split.ppx。选择目录可单独导入代理方案。请核对迁移后的进程和域名规则。</p>}
    <p className="sb-risk"><ShieldAlert size={15}/>导入后订阅链接和节点凭据将以明文保存在本机。请勿分享配置文件。</p>
    <div className="sb-row">
      {(!macOS || found) && <button className="secondary" onClick={() => request('import')}>{macOS ? '导入本机 v2rayN 和分流规则' : '自动查找并导入'}</button>}
      <button className="link" onClick={() => request('choose')}><FolderOpen size={15}/>{macOS ? '选择配置目录' : '选择 v2rayN.exe'}</button>
    </div>
  </div>
}

function Settings({ view, draft, update }: { view: BoxView; draft: Plan; update: Update }) {
  return <>
    <h3>本地监听端口</h3>
    <div className="sb-ports">
      {(['port', 'ispPort'] as const).map(key => <label key={key}>{key === 'port' ? '常规入口' : '固定 ISP 入口'}
        <span>127.0.0.1<input type="number" min={1} max={65535} value={draft[key] || ''}
          onChange={e => update({ [key]: Number(e.target.value) })}/></span>
      </label>)}
    </div>
    <div className="sb-row"><p>两个入口均支持 HTTP 和 SOCKS5。</p>
      <button className="link" onClick={() => update({ port: 20808, ispPort: 20809 })}>填入旁路端口</button>
      <button className="link" onClick={() => update({ port: 10808, ispPort: macOS ? 10818 : 10809 })}>填入原端口</button>
    </div>
    <div className="sb-insecure">
      <Toggle label="手动连接时允许使用跳过证书验证的线路" enabled={draft.acceptInsecure} change={acceptInsecure => update({ acceptInsecure })}/>
      <p>此类线路无法确认对端身份。手动切换线路时可能需要重新确认。自动连接按已保存的线路启动，不受此开关影响。</p>
    </div>
    {view.running && <p>请先停止托管代理，再重新导入或从磁盘加载配置。</p>}
  </>
}

function ConfirmDialog({ action, view, draft, cancel, submit }: {
  action: Confirm; view: BoxView; draft: Plan; cancel: () => void; submit: (plan?: Plan) => void
}) {
  const modal = useRef<HTMLDialogElement>(null)
  const [allow, setAllow] = useState(draft.acceptInsecure)
  const current = view.catalog && selection(view.catalog, draft)
  const switching = action === 'node' || action === 'isp'
  const start = action === 'start' || action === 'apply' || switching
  const stop = action === 'stop'
  const refresh = action === 'refresh'
  const reload = action === 'reload'
  const title = switching ? actions[action] : action === 'apply' ? '保存并应用设置'
    : start ? (view.running ? '保存并重启代理' : '保存并启动代理')
    : stop || reload || refresh ? actions[action] : '重新导入配置'
  useEffect(() => {
    const el = modal.current!
    el.showModal()
    return () => el.close()
  }, [])
  return <dialog ref={modal} aria-labelledby="sb-confirm" className="sb-dialog" onCancel={cancel}>
    <h2 id="sb-confirm">{title}</h2>
    {start && current ? <>
      <div className="sb-facts">
        <span>常规入口 · {draft.port}</span><b>{current.normal}</b>
        <span>ISP 入口 · {draft.ispPort}</span><b>{draft.ispBypass ? '熔断中 · Proxy' : current.isp}</b>
        {!switching && <><span>系统代理</span><b>{proxyMode(draft)}</b>
        <span>路由模式</span><b>{modes[draft.routeMode]}</b>
        <span>应用 TUN</span><b>{draft.tun ? '开启 · ' + draft.apps.length + ' 条进程规则' : '关闭'}</b>
        {draft.tun && <><span>IPv6 直连</span><b>{ipv6Modes[draft.ipv6Mode]}</b></>}</>}
      </div>
      {view.running && action === 'start' && <p>{restartReason(view,draft)}，重启将中断此代理上的现有连接。</p>}
      {view.running && action !== 'start' && <p>无需重启代理，已建立的连接沿用原出口。</p>}
      {!switching && (draft.systemProxy || draft.clearProxy) && <p>{macOS ? '将修改当前 Wi-Fi 或以太网的代理设置。' : '将修改当前用户的 Windows 代理设置。'}请先退出其他系统代理客户端。</p>}
      {action === 'start' && draft.tun && <p className="sb-risk">TUN 需管理员权限，会改变系统路由，可能影响办公 VPN 和 DNS。请先关闭其他透明代理。</p>}
      {current.insecure && <label className="sb-agree">
        <input type="checkbox" checked={allow} onChange={e => setAllow(e.target.checked)}/>
        允许本方案使用跳过证书验证的线路。我了解这可能导致对端身份无法确认。
      </label>}
    </> : <p>{stop ? '依赖这两个入口的连接会中断，其他客户端不受托管。确认停止当前 sing-box 实例？'
      : refresh ? '将联网访问配置中的机场订阅地址，用返回的节点更新本机配置。请先保存未完成的修改并备份手动编辑的节点。'
      : reload ? '以磁盘上的 profile.json 和 plan.json 覆盖当前编辑内容，未保存的修改会丢失。'
      : '将重新读取本机订阅、节点和路由，替换当前配置。请先备份手动编辑的文件。'}</p>}
    <div className="sb-row">
      <button className="secondary" onClick={cancel}>取消</button>
      <button className="primary" disabled={!!(start && current?.insecure && !allow)}
        onClick={() => submit(start ? { ...draft, acceptInsecure: allow } : undefined)}>{title}</button>
    </div>
  </dialog>
}

export function SingBox({ record }: { record: (message: string) => void }) {
  const [create, setCreate] = useState(false)
  const [revision, setRevision] = useState(0)
  const tests = useLineTests(revision)
  const [view, setView] = useState<BoxView>()
  const [draft, setDraft] = useState<Plan>()
  const [busy, setBusy] = useState<Action | 'pick' | null>('view')
  const [panel, setPanel] = useState<Panel>('overview')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [stale, setStale] = useState(false)
  const [confirm, setConfirm] = useState<Confirm>()
  const [line, setLine] = useState<Plan>()
  const sequence = useRef(0)
  const feedback = useRef<HTMLDivElement>(null)

  function update(change: Partial<Plan>) {
    if (view && change.routeMode !== undefined && Object.keys(change).length===1) {
      void request('routeMode', {...view.plan, ...change})
      return
    }
    if (view && change.ipv6Mode !== undefined && Object.keys(change).length===1) {
      void request('ipv6Mode', {...view.plan, ...change})
      return
    }
    setDraft(value => value && { ...value, ...change })
    setNotice('')
    setError('')
  }

  function switchLine(change: Partial<Plan>) {
    if (!view?.catalog || !view.active) { update(change); return }
    const key = change.node !== undefined ? 'node' : 'isp'
    const next = {...view.plan, ...change}
    if (view.missing?.[key].includes(next[key])) {
      update(change)
      setNotice('这条线路尚未载入，应用并重启后才能切换。当前连接未改变。')
      return
    }
    const risky = key === 'node'
      ? view.catalog.nodes.find(n=>n.id === (next.node || view.catalog!.defaultNode))?.insecure
      : view.catalog.isp.some(n=>(!next.isp || next.isp===n.id) && n.insecure)
    const insecure = !!selection(view.catalog,next).insecure
    if (risky || (insecure && !view.plan.acceptInsecure)) {
      setLine(next)
      setConfirm(key)
    } else {
      void request(key,{...next,acceptInsecure:insecure})
    }
  }

  function updateRules(change: Partial<Plan>) {
    const key = Object.keys(change)[0]
    if (!view || !isRuleAction(key)) return
    const plan = {...view.plan, ...change}
    if (key === 'apps') {
      const invalid = validation(plan)
      if (invalid) { setNotice(''); setError(invalid); return }
    }
    void request(key, plan)
  }

  async function manageGroup(action: 'editGroup'|'editAndRefresh'|'updateOne'|'refresh', group?: Subscription) {
    const id = ++sequence.current
    setBusy(action === 'editGroup' ? 'save' : 'refresh')
    setNotice('')
    setError('')
    try {
      const next = await box(action, undefined, group)
      if (id !== sequence.current) return false
      setView(next)
      setStale(false)
      if (action !== 'editGroup') setDraft(value => value && {...value,acceptInsecure:next.plan.acceptInsecure})
      setNotice(next.notice)
      setRevision(n => n+1)
      record('sing-box · ' + (action.startsWith('edit') ? '订阅分组已保存' : '订阅更新完成'))
      return true
    } catch (e) {
      throw new Error(typeof e === 'string' && !e.includes('invoke') ? e : '订阅操作失败，请重试')
    } finally { if (id === sequence.current) setBusy(null) }
  }

  async function manageLanding(action: LandingAction, input: LandingEdit | {id:string}) {
    const id = ++sequence.current
    setBusy('save')
    setError('')
    setNotice('')
    try {
      const next = await changeLanding(action, input)
      if (id !== sequence.current) return
      setView(next)
      setNotice(next.notice)
      setRevision(n => n+1)
      setStale(false)
    } finally { if (id === sequence.current) setBusy(null) }
  }

  async function request(action: Action, plan?: Plan) {
    const id = ++sequence.current
    setBusy(action)
    setError('')
    setNotice('')
    setConfirm(undefined)
    try {
      const next = await box(action, plan)
      if (sequence.current !== id) return
      setStale(false)
      setView(next)
      if (next.cancelled) {
        setNotice(next.notice || '已取消选择，配置未变更')
        return
      }
      const load = ['import', 'choose', 'reload'].includes(action)
      if (action === 'refresh') {
        setDraft(prev => prev && {...prev, acceptInsecure:next.plan.acceptInsecure})
        setRevision(n=>n+1)
      }
      if (action==='node' || action==='isp') {
        setDraft(prev => prev && {...prev,[action]:next.plan[action],acceptInsecure:next.plan.acceptInsecure})
      } else if (isRuleAction(action) || action==='routeMode' || action==='ipv6Mode' || action==='ispBypass') {
        setDraft(prev => prev && {...prev,[action]:next.plan[action]})
      } else if (!draft || load || action === 'save' || action === 'start' || action === 'apply') setDraft(next.plan)
      if (load || action==='start') setRevision(n=>n+1)
      if (load) setPanel('overview')
      setNotice(next.notice || complete[action] || '')
      if (complete[action]) record('sing-box · ' + (action === 'ispBypass' ? next.notice : complete[action]))
    } catch (reason) {
      if (sequence.current !== id) return
      setError(typeof reason === 'string' && !reason.includes('invoke') ? reason : '操作未完成，请刷新后重试。')
      if (['view', 'status', 'start', 'stop'].includes(action)) setStale(true)
      if (complete[action]) record('sing-box · ' + actions[action] + '未完成')
    } finally { if (sequence.current === id) setBusy(null) }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => request('view'), 0)
    return () => { window.clearTimeout(timer); ++sequence.current }
  }, [])

  useEffect(() => {
    if (!busy && (notice || error)) feedback.current?.scrollIntoView({ block: 'nearest' })
  }, [busy, notice, error])

  // Do not overwrite unsaved edits or a more recent user operation with a poll response.
  useEffect(() => {
    if (busy || !view || confirm || (!view.running && !view.starting && !stale && !view.portsBusy)) return
    const id = sequence.current
    let closed = false
    let pending = false
    async function poll() {
      if (document.hidden || pending) return
      pending = true
      try {
        const next = await box('status')
        if (closed || sequence.current !== id) return
        if (view?.starting && !next.starting) {
          setDraft(next.plan)
          setNotice(next.notice)
          record(next.running ? 'sing-box · 已自动连接' : 'sing-box · 自动连接未完成')
        } else if (next.running !== view?.running) {
          setNotice(next.notice || (next.running ? '代理已启动' : '托管代理已停止'))
          record(next.running ? 'sing-box · 代理已启动' : 'sing-box · 托管代理已停止')
        } else if (next.active?.systemProxy !== view?.active?.systemProxy && next.notice) {
          setNotice(next.notice)
        }
        setView(next)
        setStale(false)
      } catch {
        if (!closed && sequence.current === id) setStale(true)
      } finally { pending = false }
    }
    const timer = window.setInterval(poll, view.starting || (view.running && !view.google) ? 1000 : 4000)
    window.addEventListener('focus', poll)
    return () => { closed = true; clearInterval(timer); window.removeEventListener('focus', poll) }
  }, [busy, !!view, view?.running, view?.starting, !!view?.google, view?.active?.systemProxy, view?.portsBusy, stale, confirm])

  async function pick() {
    if (!draft) return
    const id = ++sequence.current
    setBusy('pick')
    try {
      const path = await chooseExe()
      if (!path || sequence.current !== id) return
      if (draft.apps.some(a => a.path.toLowerCase() === path.toLowerCase())) { setError('此进程路径已有规则。'); return }
      updateRules({ apps: [...draft.apps, { path, target: 'normal', enabled:true }] })
    } catch {
      if (sequence.current === id) setError('无法选择程序，请手动填写进程名或完整路径。')
    } finally { if (sequence.current === id) setBusy(null) }
  }

  const catalog = view?.catalog
  const disabled = !!busy || !!view?.readOnly || !!view?.starting
  const invalid = draft && validation(draft)
  const dirty = draft && JSON.stringify(draft) !== JSON.stringify(view?.plan)
  const active = !stale && view?.running ? view.active : null
  const bypass = view?.active?.ispBypass ?? view?.plan.ispBypass
  const reason = view && draft ? restartReason(view,draft) : ''
  const pending = active && (reason || JSON.stringify(draft) !== JSON.stringify(active))
  const portsBusy = view?.portsBusy && draft?.port === view.plan.port && draft?.ispPort === view.plan.ispPort
  const busyLabel = busy === 'pick' ? '选择程序' : busy && actions[busy]
  const ruleStatus = isRuleAction(busy) ? '正在校验并更新规则…' : notice || (active
    ? '修改自动保存，新连接立即生效。已建立的连接沿用原出口。'
    : '修改自动保存，启动代理后生效。')
  const status = stale ? '状态未知' : view?.starting ? '正在自动连接' : view?.running ? '运行中' : view ? '未启动' : '正在读取状态'
  return <div className="sb">
    <div className="sb-row sb-head">
      <Mark id="singbox"/>
      <div className="grow">
        <h2>sing-box <b className={active ? 'sb-live' : undefined}>{status}</b></h2>
        <small>{view?.version && 'v' + view.version}{catalog && ' · ' + catalog.groups.length + ' 组 · ' + catalog.nodes.length + ' 个节点'}</small>
      </div>
      {view && (catalog || view.autoConnect) && <button className="sb-auto" role="switch" aria-checked={view.autoConnect}
        title="下次打开 NetDock 时沿用已保存的方案。线路跳过证书验证时仅提示，不阻止自动连接。开关立即保存。"
        disabled={disabled} onClick={() => request(view.autoConnect ? 'disableStartup' : 'enableStartup')}>
        自动连接<span className="switch"/>
      </button>}
      <button className="icon" aria-label="刷新托管状态" disabled={!!busy} onClick={() => request(view ? 'status' : 'view')}><RefreshCw size={16}/></button>
      {view?.running && <>
        <button className="secondary" title={bypass ? '测试两个入口的连通性，固定入口已改走 Proxy' : '通过两个入口访问 Google 204 和 Cloudflare Trace，对比公网出口'} disabled={disabled || stale} onClick={() => request('test')}><Activity size={15}/>测试出口</button>
        <button className="secondary sb-stop" disabled={disabled} onClick={() => setConfirm('stop')}><Square size={13}/>停止</button>
      </>}
    </div>
    {busyLabel && !(isRuleAction(busy) && panel === 'rules') && <div className="sb-message" role="status">正在{busyLabel}…</div>}
    {active?.tun && view?.ipv6 && <Ipv6Status health={view.ipv6}/>}
    {panel !== 'rules' && (error || notice) && <div className="sb-message" ref={feedback} role={error || view?.startupError ? 'alert' : 'status'}>{error || notice}</div>}
    {view?.readOnly && <p>开发模式仅显示状态。请在打包后的 NetDock 桌面应用中导入和启动。</p>}
    {view && draft && <fieldset disabled={disabled} aria-busy={!!busy}>
      {!catalog ? <Source found={view.sourceFound} request={action => request(action)}/> : <>
        {!macOS && view.sourceFound && (draft.systemProxy || draft.clearProxy) && <div className="sb-message" role="alert">v2rayN 仍在运行。启动前请先退出 v2rayN，并行测试请选「不改变系统代理」。</div>}
        <div className="sb-tabs" role="group" aria-label="代理方案">
          {(Object.keys(panels) as Panel[]).map(id => <button key={id} aria-pressed={panel === id} onClick={() => setPanel(id)}>{panels[id]}</button>)}
        </div>
        {(panel === 'subs' || bypass) && <div className={'sb-row sb-isp-bypass' + (bypass ? ' enabled' : '')}>
          {bypass ? <CircleAlert size={18}/> : <Network size={18}/>}
          <div className="grow">
            <strong>{bypass ? (view.running ? 'ISP 已熔断 · 改走 Proxy' : 'ISP 已熔断 · 启动后走 Proxy') : 'ISP 熔断'}</strong>
            <small>{bypass ? '原规则和线路已保留。可单独测试 ISP 地址，恢复后取消熔断。' :
              '将原走 ISP 的网站、应用和固定入口切到当前 Proxy。相关连接可能需要重连。'}</small>
          </div>
          {panel === 'subs' ? <button className="secondary" disabled={stale}
            onClick={() => request('ispBypass', {...view.plan, ispBypass: !bypass})}>
            {bypass ? '取消熔断' : '熔断 ISP'}
          </button> : <button className="link" onClick={() => setPanel('subs')}>前往订阅<ChevronRight size={14}/></button>}
        </div>}
        {panel === 'nodes' && <Routes catalog={catalog} draft={draft} update={switchLine} running={active} missing={view.missing} tests={tests}
          create={()=>{setCreate(true);setPanel('subs')}} refresh={()=>setConfirm('refresh')}/>}
        {panel === 'subs' && <><SubscriptionPanel revision={revision} createOnOpen={create} created={()=>setCreate(false)}
          onSave={(group,refresh)=>manageGroup(refresh?'editAndRefresh':'editGroup',group)}
          onRefresh={group=>manageGroup(group?'updateOne':'refresh',group)}/>
          <LandingPanel revision={revision} running={!!active} bypass={!!bypass} tests={tests} save={manageLanding}
            hop={draft.isp} hopName={selection(catalog,draft).isp}/></>}
        {panel === 'overview' && <Overview draft={draft} catalog={catalog} sites={view.ispSites} update={updateRules} open={setPanel}/>}
        {panel === 'rules' && <>
          {draft.routeMode !== 'rule' && <div className="sb-message">当前为{modes[draft.routeMode]}，常规入口不使用自定义规则。
            <button className="link" onClick={() => update({routeMode:'rule'})}>切回规则分流</button></div>}
          <RouteRules ispSites={view.ispSites} plan={draft} catalog={catalog} update={updateRules} status={ruleStatus} error={error} openApps={() => setPanel('apps')}/>
        </>}
        {panel === 'apps' && <>
          <Toggle label="启用 TUN 白名单" enabled={draft.tun} change={tun => update({ tun })}/>
          {draft.tun && <div className="sb-app-summary"><span>浏览器 <b>按网站分流</b></span><SteamPolicy/><span>未选中应用 <b>直连</b></span></div>}
          <AppRules draft={draft} update={updateRules} pick={pick}/>
        </>}
        {panel === 'settings' && <>
          <Modes draft={draft} update={update} open={setPanel}/>
          <div className="sb-ipv6-setting">
            <label>IPv6 直连
              <select disabled={!draft.tun} value={draft.ipv6Mode} onChange={e=>update({ipv6Mode:e.target.value as Plan['ipv6Mode']})}>
                {Object.entries(ipv6Modes).map(([id,name])=><option key={id} value={id}>{name}</option>)}
              </select>
            </label>
            <small>{!draft.tun ? '开启应用 TUN 后可用。' : draft.ipv6Mode === 'auto'
              ? '连续 3 轮确认 IPv6 故障且 IPv4 可用时，公网双栈域名改用 IPv4。连续 2 轮恢复后自动切回。'
              : draft.ipv6Mode === 'native' ? '保留原有 DNS 结果，停止自动检测。' : '仅对 TUN 普通 DNS 生效。保留内网和纯 IPv6 域名。'}</small>
          </div>
          <details className="sb-fold"><summary>{macOS ? 'macOS' : 'Windows'} 系统代理</summary>
            {draft.systemProxy && <p>系统入口　{!macOS && draft.tun?'127.0.0.2':'127.0.0.1'}:{draft.port}</p>}
            <SystemProxy draft={draft} update={update}/>
          </details>
          <details className="sb-fold" open={!!portsBusy || selection(catalog,draft).insecure}><summary>本地端口与证书</summary>
            <Settings view={view} draft={draft} update={update}/>
          </details>
          {active && <details className="sb-fold"><summary>连接诊断</summary>
            <div className="sb-google" role="status">
              <span>Google HTTPS</span>
              <b>{view.google ? (view.google.httpsMs === null ? '未响应' : view.google.httpsMs+' ms') : '检测中…'}</b>
              {view.google && <><span>Ping {view.google.ping ? '成功' : '未响应'}</span><time>{clock(view.google.at)}</time></>}
              <button className="link" disabled={!view.google} onClick={()=>request('ping')}>重新检测</button>
            </div>
          </details>}
          <details className="sb-fold"><summary>配置文件与导入</summary>
            <div className="sb-row">
              <button className="secondary" onClick={() => request('folder')}>打开配置目录</button>
              <button className="secondary" disabled={view.running} onClick={() => setConfirm('reload')}>从磁盘重新加载</button>
            </div>
            <fieldset disabled={view.running}><Source found={view.sourceFound} request={setConfirm}/></fieldset>
          </details>
        </>}
      </>}
      {catalog && (panel !== 'rules' || !active || dirty || pending) &&
        <div className="sb-bar">
          {portsBusy && <button className="sb-risk" onClick={() => setPanel('settings')}><CircleAlert size={15}/>端口已占用，请修改入口或退出原代理。<ChevronRight size={14}/></button>}
          {invalid && <div role="alert">{invalid}</div>}
          <div className="sb-row">
            <span className="grow"><small>{busyLabel ? '正在' + busyLabel + '…' : reason ? reason+'，需重启' : dirty ? '修改待保存' : pending ? '有设置待应用' : ''}</small>
              {selection(catalog, draft).insecure && <button className="sb-risk" title="所选线路包含跳过证书验证的节点，点击查看" onClick={() => setPanel('settings')}>
                <ShieldAlert size={15}/>含跳过证书验证的节点
              </button>}
              {dirty && <button className="link" onClick={() => update(view.plan)}>撤销修改</button>}</span>
            <button className="secondary" disabled={!!invalid} onClick={() => request('check', draft)}><FileCheck2 size={15}/>校验</button>
            {(!active || reason) && <button className="secondary" disabled={!!invalid} onClick={() => request('save', draft)}>保存</button>}
            {(!active || pending || dirty) && <button className="primary" disabled={!!invalid || stale || !!portsBusy}
              onClick={() => setConfirm(active && !reason ? 'apply' : 'start')}>
              <Play size={14}/>{active ? reason ? '应用并重启' : '保存并应用' : '启动代理'}
            </button>}
          </div>
        </div>
      }
    </fieldset>}
    {confirm && view && draft && <ConfirmDialog action={confirm} draft={(confirm==='node'||confirm==='isp') && line ? line : draft} view={view}
      cancel={() => setConfirm(undefined)} submit={plan => request(confirm, plan)}/>}
  </div>
}
