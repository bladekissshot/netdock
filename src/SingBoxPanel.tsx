import { useEffect, useRef, useState } from 'react'
import { Activity, ArrowUp, Check, ChevronRight, CircleAlert, FileCheck2, FolderOpen, Globe2, Import, Network, Play, Plus, RefreshCw, Search, ShieldAlert, Square, Trash2 } from 'lucide-react'
import { box, chooseExe, type Action, type BoxView, type Catalog, type Subscription, type Plan, type Target } from './singbox'
import { SubscriptionPanel } from './SubscriptionPanel'
import { RouteRules } from './RouteRules'
import { Mark } from './Mark'
import { clock } from './model'
import './singbox.css'

const targets: Record<Target, string> = { normal: '机场', isp: '固定 ISP', direct: '直连', block: '阻止' }
const panels = { nodes: '服务器', subs: '订阅分组', rules: '路由设置', system: '系统代理', apps: '应用 TUN', settings: '更多设置' }
type Panel = keyof typeof panels
type Lane = 'normal' | 'isp'
type Confirm = 'start' | 'stop' | 'choose' | 'import' | 'refresh' | 'reload'
type Update = (change: Partial<Plan>) => void
const actions: Record<Action, string> = {
  enableStartup: '开启自动连接', disableStartup: '关闭自动连接', ping: '探测 Google',
  view: '读取本机状态', status: '刷新状态', import: '读取本机配置', choose: '选择配置来源',
  start: '启动代理', stop: '停止代理', check: '校验配置', test: '测试两条入口', save: '保存方案',
  folder: '打开配置目录', reload: '从磁盘重新加载', refresh: '更新订阅',
}
const complete: Partial<Record<Action, string>> = {
  enableStartup: '已开启启动时自动连接', disableStartup: '已关闭启动时自动连接',
  import: '已读取本机配置', choose: '已读取所选配置', save: '已保存方案',
  start: '已启动托管代理', stop: '已停止托管代理', check: '配置校验完成', test: '入口测试完成',
  reload: '已重新加载磁盘配置', refresh: '订阅更新完成',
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
    return '请在更多设置中填写 1 至 65535 之间的端口。'
  if (plan.port === plan.ispPort) return '常规入口和 ISP 入口不能使用同一个端口。'
  if (plan.tun && !plan.apps.length) return '启用应用 TUN 时，至少需要添加一条进程规则。'
  if (plan.apps.some(rule => !rule.path.trim())) return '请填写应用 TUN 中的空白进程，或删除该行。'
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
    <label>路由模式
      <select value={draft.routeMode} onChange={e => update({routeMode:e.target.value as Plan['routeMode']})}>
        {Object.entries(modes).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
    </label>
    <button className="link" onClick={() => open('apps')}>TUN {draft.tun ? '已启用' : '关闭'}<ChevronRight size={13}/></button>
  </div>
}

function Routes({ catalog, draft, update, running, create, refresh }: {
  catalog: Catalog; draft: Plan; update: Update; running: Plan | null; create:()=>void; refresh:()=>void
}) {
  const [lane, setLane] = useState<Lane>('normal')
  const [search, setSearch] = useState('')
  const [group, setGroup] = useState('')
  const list = useRef<HTMLDivElement>(null)
  const current = selection(catalog, draft)
  const normal = lane === 'normal'
  const nodes: Array<Catalog['isp'][number] & { group?: string; protocol?: string }> = normal ? catalog.nodes : catalog.isp
  const chosen = normal ? draft.node || catalog.defaultNode : draft.isp
  const active = running && (normal ? running.node || catalog.defaultNode : running.isp)
  const query = search.trim().toLowerCase()
  const results = nodes.filter(n => (!group || n.group === group)
    && [n.name, n.protocol, n.group].join(' ').toLowerCase().includes(query))
  function change(id: string) {
    if (chosen === id && (normal ? draft.node : draft.isp) === id) return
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
      {(['normal', 'isp'] as const).map(id => <button key={id} aria-pressed={lane === id}
        onClick={() => { setLane(id); setSearch(''); setGroup('') }}>
        <span>{id === 'normal' ? <Globe2 size={15}/> : <Network size={15}/>}
          {id === 'normal' ? 'Proxy · 机场节点' : 'ISP · 前置节点'}<ChevronRight size={14}/></span>
        <b title={current[id]}>{current[id]}</b>
      </button>)}
    </div>
    {normal ? <div className="sb-group-strip">
      {['', ...catalog.groups].map((name,i) => <button key={i} title={name || '全部服务器'} aria-pressed={group === name}
        onClick={() => setGroup(name)}><span>{name || '全部'}</span><small>{name ? nodes.filter(n=>n.group===name).length : nodes.length}</small></button>)}
    </div> : <p>前置服务器负责到达同一静态 ISP。选择「自动优选」可按整条代理链的延迟选线。</p>}
    <div className="sb-list" ref={list} role="group" aria-label={normal ? '机场服务器' : 'ISP 前置线路'}>
      <div className="sb-node sb-colhead"><span>#</span><span>服务器别名</span><span>{normal ? '协议' : '类型'}</span><span>{normal ? '订阅分组' : '落地'}</span><span>状态</span></div>
      {!normal && <button className="sb-node" aria-pressed={!chosen} onClick={() => change('')}>
        <Activity size={16} className="blue"/><b>自动优选</b><small>自动测速</small><small>固定 ISP</small>
        <small>{active === '' ? '使用中' : !chosen ? '已选' : ''}</small>
      </button>}
      {results.map((n,i) => <button className="sb-node" key={n.id} aria-pressed={n.id === chosen} onClick={() => change(n.id)}>
        {n.id === chosen ? <Check size={15}/> : <small>{i+1}</small>}
        <b title={n.name}>{n.name}</b><small>{n.protocol ?? '代理链'}</small>
        <small title={n.group}>{n.group ?? '固定 ISP'}</small>
        <small className="sb-state">{n.insecure && <span title="此线路跳过证书验证"><ShieldAlert size={13}/></span>}
          {n.id === active ? '使用中' : n.id === chosen ? '已选' : ''}</small>
      </button>)}
      {!results.length && <p className="sb-none">没有匹配的服务器，请检查筛选或更新订阅。</p>}
    </div>
    <div className="sb-row sb-help"><small>共 {results.length} 条 · 单击选择，{running ? '应用并重启' : '启动代理'}后生效</small>
      {normal && draft.node && <button className="link" onClick={() => change('')}>恢复默认节点</button>}
    </div>
  </>
}

function AppRules({ draft, update, pick }: {draft: Plan; update: Update; pick: () => void}) {
  const items = draft.apps
  return <div className="sb-editor">
    <div className="sb-row">
      <h3>应用进程 · {items.length}</h3>
      <button className="link" onClick={pick}><FolderOpen size={15}/>选择 EXE</button>
      <button className="secondary" onClick={() => update({apps:[...items, {path:'',target:'normal'}]})}><Plus size={15}/>添加进程</button>
    </div>
    {items.map(({ path, target }, i) => <div className="sb-edit-line" key={i}>
      <input aria-label={'应用进程'+(i+1)} spellCheck={false} autoComplete="off" placeholder="codex.exe 或完整路径"
        className="sb-path" title={path} value={path} onChange={e => update({apps:items.map((a,j)=>i===j?{...a,path:e.target.value}:a)})}/>
      <select aria-label={'第 '+(i+1)+' 条规则的出口'} value={target}
        onChange={e => update({apps:items.map((a,j)=>i===j?{...a,target:e.target.value as Target}:a)})}>
        {Object.entries(targets).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
      <button className="icon" title="上移" disabled={i===0} onClick={() => {
        const next = items.slice()
        next.splice(i-1,0,...next.splice(i,1))
        update({apps:next})
      }}><ArrowUp size={15}/></button>
      <button className="icon" title="删除" onClick={() => update({apps:items.filter((_,j)=>i!==j)})}><Trash2 size={15}/></button>
    </div>)}
    <p>进程名匹配所有同名程序。子进程需要单独添加，完整路径的优先级可上移。</p>
  </div>
}

function SystemProxy({draft,update}:{draft:Plan;update:Update}){
  const exceptions = draft.bypass.split(/[;；,，\r\n]/).filter(s=>s.trim()).length
  return <div className="sb-proxy">
    <h3>系统代理设置</h3>
    <p>选择上方「自动配置系统代理」，使用 Windows 代理的浏览器和应用将连接到 127.0.0.1:{draft.port}。常用组合是自动配置系统代理 + 规则分流。</p>
    <div className="sb-row">
      <button className="secondary" onClick={()=>update({systemProxy:true,clearProxy:false,routeMode:'rule'})}>自动配置 + 规则分流</button>
      <button className="secondary" onClick={()=>update({systemProxy:true,clearProxy:false,routeMode:'global'})}>自动配置 + 全局代理</button>
    </div>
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
      <p>用分号或换行分隔。要同时绕过主域名和子域名，可填写 example.com;*.example.com。这里的地址由 Windows 直接连接，全局代理也会绕过。显式代理和 TUN 不受此列表控制。</p>
      {!draft.systemProxy && <div className="sb-message">当前选择「{proxyMode(draft)}」，例外列表将在自动配置系统代理时生效。</div>}
    </div>
  </div>
}

function ImportedRules({ catalog }: { catalog: Catalog }) {
  const [filter, setFilter] = useState('')
  const query = filter.trim().toLowerCase()
  return <div className="sb-original">
    <div className="sb-row"><h3>导入规则 · 只读</h3><small>{catalog.routes} 套方案 · 共 {catalog.ruleCount} 条</small></div>
    <p>以下为导入时使用的规则。进程匹配以「应用 TUN」中的设置为准。</p>
    <label className="sb-search"><Search size={15}/><input type="search" aria-label="查找导入规则" value={filter} onChange={e => setFilter(e.target.value)} placeholder="查找域名、网段或出口"/></label>
    <div className="sb-rules">
      {catalog.rules.map((rule, i) => {
        const label = targets[rule.target as Target] ?? rule.target
        const full = !query || (rule.kind + label).toLowerCase().includes(query)
        const found = full ? rule.values : rule.values.filter(s => s.toLowerCase().includes(query))
        if (!full && !found.length) return null
        return <details key={i} open={!!query}>
          <summary><b>{i + 1}. {rule.kind}</b><small>{found.length} 项</small><span>{label}</span></summary>
          <div>{found.map((s, index) => <small key={index}>{s}</small>)}</div>
        </details>
      })}
      <p className="sb-none">没有匹配的规则</p>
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
    <p>从已有的 v2rayN 安装中读取订阅、节点、代理链和当前路由方案。保留原文件和正在运行的客户端。</p>
    <p className="sb-risk"><ShieldAlert size={15}/>导入后订阅链接和节点凭据将以明文保存在本机。请勿分享配置文件。</p>
    <div className="sb-row">
      <button className="secondary" onClick={() => request('import')}>自动查找并导入</button>
      <button className="link" onClick={() => request('choose')}><FolderOpen size={15}/>选择 v2rayN.exe</button>
    </div>
  </div>
}

function Settings({ view, draft, update }: { view: BoxView; draft: Plan; update: Update }) {
  return <>
    <h3>本地监听端口</h3>
    <p>与原代理并行测试时，选择「不改变系统代理」、关闭应用 TUN，并使用空闲端口。</p>
    <div className="sb-ports">
      {(['port', 'ispPort'] as const).map(key => <label key={key}>{key === 'port' ? '常规入口' : '固定 ISP 入口'}
        <span>127.0.0.1<input type="number" min={1} max={65535} value={draft[key] || ''}
          onChange={e => update({ [key]: Number(e.target.value) })}/></span>
      </label>)}
    </div>
    <div className="sb-row"><p>两个入口均支持 HTTP 和 SOCKS5。</p>
      <button className="link" onClick={() => update({ port: 20808, ispPort: 20809 })}>填入旁路端口</button>
      <button className="link" onClick={() => update({ port: 10808, ispPort: 10809 })}>填入原端口</button>
    </div>
    <div className="sb-insecure">
      <Toggle label="允许使用跳过证书验证的线路" enabled={draft.acceptInsecure} change={acceptInsecure => update({ acceptInsecure })}/>
      <p>此类线路无法确认对端身份。切换节点或前置线路后需重新确认。</p>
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
  const start = action === 'start'
  const stop = action === 'stop'
  const refresh = action === 'refresh'
  const reload = action === 'reload'
  const title = start ? (view.running ? '保存并重启代理' : '保存并启动代理')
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
        <span>ISP 入口 · {draft.ispPort}</span><b>{current.isp}</b>
        <span>系统代理</span><b>{proxyMode(draft)}</b>
        <span>路由模式</span><b>{modes[draft.routeMode]}</b>
        <span>应用 TUN</span><b>{draft.tun ? '开启 · ' + draft.apps.length + ' 条进程规则' : '关闭'}</b>
      </div>
      {view.running && <p>重启将中断此代理上的现有连接。</p>}
      {(draft.systemProxy || draft.clearProxy) && <p>将修改当前用户的 Windows 代理设置。请先退出其他系统代理客户端。</p>}
      {draft.tun && <p className="sb-risk">TUN 需管理员权限，会改变系统路由，可能影响办公 VPN 和 DNS。请先关闭其他透明代理。</p>}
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
  const [view, setView] = useState<BoxView>()
  const [draft, setDraft] = useState<Plan>()
  const [busy, setBusy] = useState<Action | 'pick' | null>('view')
  const [panel, setPanel] = useState<Panel>('nodes')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [stale, setStale] = useState(false)
  const [confirm, setConfirm] = useState<Confirm>()
  const sequence = useRef(0)
  const feedback = useRef<HTMLDivElement>(null)

  function update(change: Partial<Plan>) {
    setDraft(value => value && { ...value, ...change })
    setNotice('')
    setError('')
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
      if (action !== 'editGroup') setDraft(value => value && {...value,acceptInsecure:false})
      setNotice(next.notice)
      setRevision(n => n+1)
      record('sing-box · ' + (action.startsWith('edit') ? '订阅分组已保存' : '订阅更新完成'))
      return true
    } catch (e) {
      throw new Error(typeof e === 'string' && !e.includes('invoke') ? e : '订阅操作失败，请重试')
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
        setDraft(prev => prev && {...prev, acceptInsecure:false})
        setRevision(n=>n+1)
      }
      if (!draft || load || action === 'save' || action === 'start') setDraft(next.plan)
      if (load) setPanel('nodes')
      setNotice(next.notice || complete[action] || '')
      if (complete[action]) record('sing-box · ' + complete[action])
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
      update({ apps: [...draft.apps, { path, target: 'normal' }] })
    } catch {
      if (sequence.current === id) setError('无法选择程序，请手动填写进程名或完整路径。')
    } finally { if (sequence.current === id) setBusy(null) }
  }

  const catalog = view?.catalog
  const disabled = !!busy || !!view?.readOnly || !!view?.starting
  const invalid = draft && validation(draft)
  const dirty = draft && JSON.stringify(draft) !== JSON.stringify(view?.plan)
  const active = !stale && view?.running ? view.active : null
  const pending = active && (view?.needsRestart || JSON.stringify(draft) !== JSON.stringify(active))
  const portsBusy = view?.portsBusy && draft?.port === view.plan.port && draft?.ispPort === view.plan.ispPort
  const busyLabel = busy === 'pick' ? '选择程序' : busy && actions[busy]
  const status = stale ? '状态未知' : view?.starting ? '正在自动连接' : view?.running ? '运行中' : view ? '未启动' : '正在读取状态'
  return <div className="sb">
    <div className="sb-row sb-head">
      <Mark id="singbox"/>
      <div className="grow">
        <h2>sing-box <b className={active ? 'sb-live' : undefined}>{status}</b></h2>
        <small>{view?.version && 'v' + view.version}{catalog && ' · ' + catalog.groups.length + ' 组 · ' + catalog.nodes.length + ' 个节点'}</small>
      </div>
      {view && (catalog || view.autoConnect) && <button className="sb-auto" role="switch" aria-checked={view.autoConnect}
        title="下次打开 NetDock 时，自动配置系统代理、使用规则分流和最后保存的节点。开关立即保存。"
        disabled={disabled} onClick={() => request(view.autoConnect ? 'disableStartup' : 'enableStartup')}>
        启动时自动连接<span className="switch"/>
      </button>}
      <button className="icon" aria-label="刷新托管状态" disabled={!!busy} onClick={() => request(view ? 'status' : 'view')}><RefreshCw size={16}/></button>
      {view?.running && <>
        <button className="secondary" title="通过两个入口访问 Google 204 和 Cloudflare Trace，对比公网出口" disabled={disabled || stale} onClick={() => request('test')}><Activity size={15}/><span>测试<span className="sb-full-label">连通与</span>出口</span></button>
        <button className="secondary sb-stop" disabled={disabled} onClick={() => setConfirm('stop')}><Square size={13}/>停止</button>
      </>}
    </div>
    {active && <div className="sb-active">
      <span>常规 <b>127.0.0.1:{active.port}</b></span><span>ISP <b>127.0.0.1:{active.ispPort}</b></span>
      <span><b>{proxyMode(active)} · {modes[active.routeMode]}</b></span><span>TUN <b>{active.tun ? '开' : '关'}</b></span>
    </div>}
    {active && view && <div className="sb-google" role="status">
      <span>www.google.com</span>
      {view.google ? <>
        <b className={view.google.httpsMs !== null ? 'sb-live' : 'sb-risk'}>
          {view.google.httpsMs !== null ? '代理可达 · ' + view.google.httpsMs + ' ms' : '代理 HTTPS 未响应'}
        </b>
        <span title="ICMP 按 Windows 路由发送，可能不经过代理">Ping {view.google.ping ? '成功' : '未响应'}</span>
        {view.google.at > 0 && <time>{clock(view.google.at)}</time>}
      </> : <span>正在检测 Ping 和代理 HTTPS…</span>}
      <button className="link" disabled={disabled || !view.google} onClick={() => request('ping')}>重新检测</button>
    </div>}
    {busyLabel && <div className="sb-message" role="status">正在{busyLabel}…</div>}
    {(error || notice) && <div className="sb-message" ref={feedback} role={error || view?.startupError ? 'alert' : 'status'}>{error || notice}</div>}
    {view?.readOnly && <p>开发模式仅显示状态。请在打包后的 NetDock 桌面应用中导入和启动。</p>}
    {view && draft && <fieldset disabled={disabled} aria-busy={!!busy}>
      {!catalog ? <Source found={view.sourceFound} request={action => request(action)}/> : <>
        <Modes draft={draft} update={update} open={setPanel}/>
        {view.sourceFound && (draft.systemProxy || draft.clearProxy) && <div className="sb-message" role="alert">v2rayN 仍在运行。启动前请先退出 v2rayN，并行测试请选「不改变系统代理」。</div>}
        {draft.routeMode !== 'rule' && panel === 'system' && <p className="sb-mode-note">常规入口{draft.routeMode === 'global' ? '的公网流量由机场代理，保留内置直连例外' : '直连并使用本机 DNS'}。固定 ISP 入口与应用 TUN 独立分流。</p>}
        <div className="sb-tabs" role="group" aria-label="代理方案">
          {(Object.keys(panels) as Panel[]).map(id => <button key={id} aria-pressed={panel === id} onClick={() => setPanel(id)}>{panels[id]}</button>)}
        </div>
        {panel === 'nodes' && <Routes catalog={catalog} draft={draft} update={update} running={active}
          create={()=>{setCreate(true);setPanel('subs')}} refresh={()=>setConfirm('refresh')}/>}
        {panel === 'subs' && <SubscriptionPanel revision={revision} createOnOpen={create} created={()=>setCreate(false)}
          onSave={(group,refresh)=>manageGroup(refresh?'editAndRefresh':'editGroup',group)}
          onRefresh={group=>manageGroup(group?'updateOne':'refresh',group)}/>}
        {panel === 'system' && <SystemProxy draft={draft} update={update}/>}
        {panel === 'rules' && <>
          {draft.routeMode !== 'rule' && <div className="sb-message">当前为{modes[draft.routeMode]}，常规入口不使用自定义规则。
            <button className="link" onClick={() => update({routeMode:'rule'})}>切回规则分流</button></div>}
          <RouteRules rules={draft.domains} change={domains=>update({domains})}/>
          <ImportedRules catalog={catalog}/>
        </>}
        {panel === 'apps' && <>
          {draft.codexIsp && <div className="sb-message">Codex 专用策略已启用。Codex 和 ChatGPT 的公网流量优先使用固定 ISP，公司 API 保持直连。此策略优先于下方规则。</div>}
          {draft.codexIsp && <button className="link" onClick={() => update({codexIsp:false})}>切回公司 API 后解除专用策略</button>}
          <Toggle label="启动时启用应用 TUN" enabled={draft.tun} change={tun => update({ tun })}/>
          <p>开启后由虚拟网卡接收连接，按下方进程分流。未命中的 TUN 流量直连。关闭后，仅进入本地代理的流量可能匹配进程规则。</p>
          {draft.tun && <div role="alert" className="sb-message"><CircleAlert size={16}/>需管理员权限，可能改变办公 VPN 和 DNS 的路由。请先停用其他透明代理。</div>}
          <AppRules draft={draft} update={update} pick={pick}/>
        </>}
        {panel === 'settings' && <Settings view={view} draft={draft} update={update}/>}
      </>}
      {(!catalog || panel === 'settings') && <>
        <div className="sb-source">
          <h3><FolderOpen size={16}/>本机配置文件</h3>
          <p>直接编辑 profile.json 中的订阅、节点和内置路由，或修改 plan.json 中的线路选择、应用和域名规则。两份文件均为明文，请勿外传。编辑后从磁盘重新加载。订阅地址也可在「订阅分组」直接编辑。</p>
          <div className="sb-row">
            <button className="secondary" onClick={() => request('folder')}>打开配置目录</button>
            <button className="secondary" disabled={view.running} onClick={() => setConfirm('reload')}>从磁盘重新加载</button>
          </div>
        </div>
        {catalog && <fieldset disabled={view.running}><Source found={view.sourceFound} request={setConfirm}/></fieldset>}
      </>}
      {catalog &&
        <div className="sb-bar">
          {portsBusy && <button className="sb-risk" onClick={() => setPanel('settings')}><CircleAlert size={15}/>端口已占用，请修改入口或退出原代理。<ChevronRight size={14}/></button>}
          {invalid && <div role="alert">{invalid}</div>}
          <div className="sb-row">
            <span className="grow"><small>{busyLabel ? '正在' + busyLabel + '…' : dirty ? '修改待保存' : pending ? '有更新，重启生效' : ''}</small>
              {selection(catalog, draft).insecure && <button className="sb-risk" title="所选线路包含跳过证书验证的节点，点击查看" onClick={() => setPanel('settings')}>
                <ShieldAlert size={15}/>{draft.acceptInsecure ? '已跳过证书验证' : '证书风险待确认'}
              </button>}
              {dirty && <button className="link" onClick={() => update(view.plan)}>撤销修改</button>}</span>
            <button className="secondary" disabled={!!invalid} onClick={() => request('check', draft)}><FileCheck2 size={15}/>校验</button>
            <button className="secondary" disabled={!!invalid} onClick={() => request('save', draft)}>保存</button>
            <button className="primary" disabled={!!invalid || stale || !!portsBusy} onClick={() => setConfirm('start')}>
              <Play size={14}/>{active ? '应用并重启' : '启动代理'}
            </button>
          </div>
        </div>
      }
    </fieldset>}
    {confirm && view && draft && <ConfirmDialog action={confirm} draft={draft} view={view}
      cancel={() => setConfirm(undefined)} submit={plan => request(confirm, plan)}/>}
  </div>
}
