import { useEffect, useRef, useState } from 'react'
import { Activity, ArrowRight, Boxes, Check, ChevronRight, Cpu, History, LayoutGrid, Layers, LockKeyhole, Monitor, Settings2, Sparkles, Wifi } from 'lucide-react'
import { clients, clock, isManaged, managed, nativeChoice, scenes, services, type Routes, type Running, type Service } from './model'
import { initialConfigs, ready, transition } from './managed'
import { ApplicationCenter } from './ApplicationCenter'
import { desktop, rate, useNetwork } from './network'
import icon from './app-icon.svg'
import Traffic from './Traffic'
import { Topology } from './Topology'
import { Profiles, Scenes, ServiceDialog, ServiceList } from './Workspace'

const pages = {
  overview: { name: '网络总览', icon: LayoutGrid },
  network: { name: '网络监控', icon: Activity },
  apps: { name: '应用中心', icon: Boxes },
  ai: { name: 'AI 配置', icon: Cpu },
  scenes: { name: '场景与规则', icon: Layers },
  events: { name: '事件记录', icon: History },
  settings: { name: '设置', icon: Settings2 },
}
type Page = keyof typeof pages
const order = Object.keys(pages) as Page[]

function Brand() {
  return <div className="brand"><img src={icon} alt=""/>NetDock</div>
}

export default function App() {
  const [demo, setDemo] = useState(!desktop)
  return <Dashboard key={String(demo)} demo={demo} toggleMode={() => setDemo(!demo)}/>
}

function Dashboard({ demo, toggleMode }: { demo: boolean; toggleMode: () => void }) {
  const [page, setPage] = useState<Page>('overview')
  const [service, open] = useState<Service | null>(null)
  const [running, setRunning] = useState<Running>({ ...scenes.work, game: false })
  const [configs, setConfigs] = useState(initialConfigs)
  const available = (id: Service) => isManaged(id) && ready(configs[id])
  const locked = managed.filter(id => !available(id))
  const [routes, setRoutes] = useState<Routes>({ codex: 'vpn', claude: 'proxy' })
  const [login, setLogin] = useState({ saved: false, automatic: false })
  const [events, setEvents] = useState(() => [{ time: Date.now(), message: demo ? '演示环境已就绪' : '已启动本机网络监控' }])
  const [nic, select] = useState('')
  const network = useNetwork(demo)
  const interfaces = demo && !running.vpn ? network.interfaces.filter(n => n.id !== 'tunnel') : network.interfaces
  const selected = interfaces.find(n => n.id === nic)
    ?? interfaces.find(n => /^(以太网|无线网络)/.test(n.name))
    ?? interfaces.find(n => !n.name.includes('回环')) ?? interfaces[0]
  const latest = network.history.at(-1)
  const lastState = useRef('')
  const state = network.warning || (latest ? interfaces.map(n => n.name).join('、') || '未发现网络接口' : '')
  function record(message: string) {
    const entry = { message, time: Date.now() }
    setEvents(old => [entry, ...old].slice(0, 100))
  }
  useEffect(() => {
    if (!demo && state && state !== lastState.current) {
      lastState.current = state
      record(`接口状态：${state}`)
    }
  }, [demo, state])
  function go(next: Page) {
    setPage(next)
    window.scrollTo(0, 0)
  }
  const list = <ServiceList running={running} open={open} more={page === 'overview' ? () => go('apps') : undefined}/>
  const traffic = <Traffic {...network} interfaces={interfaces} selected={selected} select={select}/>
  const adapters = <section className="panel adapters">
    <div className="panel-head"><h2>网络接口</h2><small>{interfaces.length} 个接口</small></div>
    <div className="adapter-list">{interfaces.map(item => <button key={item.id} className="row" aria-pressed={item.id === selected?.id} onClick={() => select(item.id)}>
      <span className="mark proxy"><Wifi size={18}/></span><b className="grow">{item.name}</b><small><span>↓ {rate(item.rxBps).join(' ')}</span> <span>↑ {rate(item.txBps).join(' ')}</span></small>
      {item.id === selected?.id ? <Check className="blue" size={17}/> : <ChevronRight className="end"/>}
    </button>)}</div>
    {page === 'overview' ? <button className="link" onClick={() => go('network')}>查看网络监控<ChevronRight size={15}/></button>
      : <p className="note">速率按接口分别统计，不合并物理网卡和隧道流量。</p>}
  </section>
  const timeline = <section className="panel events"><div className="panel-head"><h2>最近事件</h2>
    {page === 'events' ? <button className="link" onClick={() => setEvents([])}>清空记录</button> : <button className="link" onClick={() => go('events')}>查看全部<ChevronRight size={15}/></button>}
  </div>{events.slice(0, page === 'events' ? 100 : 4).map((event, i) => <div className="row" key={i}><time>{clock(event.time)}</time>{event.message}</div>)}
    {!events.length && <p>暂无事件</p>}</section>
  const preview = <section className="panel preview"><span className="mark proxy"><Sparkles size={20}/></span>
    <div className="grow"><b>预览配置同步与连接拓扑</b><small>本机安装绑定请前往应用中心。切换到演示模式，体验原生编辑、回读验证和场景切换。</small></div>
    <button className="secondary" onClick={toggleMode}>进入演示 <ArrowRight size={15}/></button>
  </section>
  return <div className="shell">
    <aside>
      <Brand/>
      <nav>{order.map(id => {
        const { icon: Icon, name } = pages[id]
        return <button key={id} aria-current={page === id ? 'page' : undefined} onClick={() => go(id)}><Icon/>{name}</button>
      })}</nav>
      <footer><LockKeyhole size={14}/><span>本地存储</span><small>v0.1</small></footer>
    </aside>
    <main>
      <header><h1>{pages[page].name}</h1>
        <div className="tools">
          <span className="sampling">{network.warning ? '等待采样' : latest ? `更新于 ${clock(latest.sampledAt)}` : '等待更新'}</span>
          {desktop ? <div className="segmented"><button aria-pressed={!demo} onClick={() => demo && toggleMode()}>本机</button><button aria-pressed={demo} onClick={() => !demo && toggleMode()}>演示</button></div>
            : <span className="mode" title="全部为模拟数据，不会改变实际网络"><Monitor size={15}/>演示模式</span>}
        </div>
      </header>
      {page === 'overview' && (demo ? <><div className="first-row">{traffic}{list}</div><Topology running={running} routes={routes} open={open}/></> : <><div className="first-row live">{traffic}{adapters}</div>{preview}{timeline}</>)}
      {page === 'network' && <>{traffic}{adapters}{demo && <Topology running={running} routes={routes} open={open}/>}</>}
      {page === 'events' && timeline}
      {page === 'settings' && <section className="panel"><div className="panel-head"><h2>运行与隐私</h2></div>
        <div className="row">运行环境<b>{desktop ? 'Tauri 桌面端' : '浏览器预览'}</b></div>
        <div className="row">数据来源<b>{demo ? '模拟数据' : '本机接口与安装绑定'}</b></div>
        <div className="row">采样周期<b>2 秒</b></div>
        <div className="row">事件保留<b>当前模式内最近 100 条</b></div>
        {demo && <button className="row" onClick={() => open('vpn')}>OpenConnect 凭据与自动登录（演示）<ChevronRight size={16}/></button>}
        <p className="note">切换模式或退出时清空记录和演示设置。不采集通信内容，不保存真实凭据。</p>
      </section>}
      {!demo && ['ai', 'scenes'].includes(page) && preview}
      {page === 'apps' && <ApplicationCenter demo={demo} configs={configs} running={running} open={open} record={record}
        profiles={() => go('ai')} change={(id, event) => {
          const next = transition(configs[id], event)
          if (next === configs[id]) return
          setConfigs({ ...configs, [id]: next })
          const origin = configs[id].session?.source === 'native' ? '原生编辑已回写' : '配置已提交'
          if (next.blocked || event.type === 'commit' || event.type === 'restore') {
            const message = next.blocked ? '验证失败，已冻结' : event.type === 'restore' ? '已恢复并复核' : origin
            record(`${services[id].name} · ${message} · r${next.committed.revision}`)
          }
        }}/>}
      {demo && page === 'ai' && <Profiles running={running} available={available} routes={routes} open={open} change={(key, route) => {
        if (routes[key] === route || !available(route) || !available(routes[key]) || !running[route]) return
        setRoutes({ ...routes, [key]: route })
        record(`${clients[key]} 选择了${nativeChoice[route]}`)
      }}/>}
      {demo && page === 'scenes' && <Scenes running={running} locked={locked} apply={key => {
        if (locked.length) return
        setRunning({ ...scenes[key], game: running.game })
        record(`已应用${scenes[key].name}场景`)
      }}/>}
      {service && <ServiceDialog id={service} enabled={available(service)} close={() => open(null)} running={running} routes={routes} login={login}
        updateLogin={value => {
          if (!available(service)) return
          setLogin(value)
          record(`OpenConnect · ${!value.saved ? '已撤销凭据授权' : value.automatic ? '已开启自动登录' : '仅允许保存凭据'}`)
        }} switchService={() => {
          if (!available(service)) return
          setRunning({ ...running, [service]: !running[service] })
          record(`${services[service].name} ${running[service] ? '已停止' : '已启动'}`)
          open(null)
        }}/>}
    </main>
  </div>
}
