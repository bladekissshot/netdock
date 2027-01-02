import { macOS, credentialStore, tray } from './platform'
import { useEffect, useRef, useState } from 'react'
import { Activity, Boxes, Check, ChevronRight, History, LayoutGrid, LockKeyhole, Monitor, Network, Settings2, Wifi } from 'lucide-react'
import { Topology } from './NetworkTopology'
import type { RuleFocus } from './topology'
import { clock } from './model'
import { phases, policies } from './readiness'
import { LogCenter, useDiagnostics } from './LogCenter'
import { ApplicationCenter } from './ApplicationCenter'
import { boxSummary, type BoxSummary } from './singbox'
import { desktop, rate, useNetwork } from './network'
import icon from './app-icon.svg'
import Traffic from './Traffic'
import { UsagePanel } from './UsagePanel'

const pages = {
  overview: { name: '网络总览', icon: LayoutGrid },
  network: { name: '网络拓扑', icon: Network },
  apps: { name: '应用中心', icon: Boxes },
  events: { name: '诊断日志', icon: History },
  settings: { name: '设置', icon: Settings2 },
}
type Page = keyof typeof pages
const order = Object.keys(pages) as Page[]

function Brand() {
  return <div className="brand"><img src={icon} alt=""/>NetDock</div>
}

function ProxyStatus({ open }: { open: () => void }) {
  const [summary, setSummary] = useState<BoxSummary | null>(null)
  useEffect(() => {
    let closed = false
    let timer: number
    async function update() {
      if (closed) return
      let next: BoxSummary | null = null
      if (!document.hidden) {
        try { next = await boxSummary() } catch { /* no stale success on IPC errors */ }
        if (closed) return
        setSummary(next)
      }
      timer = window.setTimeout(update, next?.starting || (next?.running && !next.google) ? 1000 : 5000)
    }
    void update()
    return () => { closed = true; window.clearTimeout(timer) }
  }, [])
  if (!summary || !(summary.running || summary.starting || summary.startupError)) return null
  const sample = summary.google
  const label = summary.startupError ? '自动连接未完成' : summary.starting ? '正在连接' :
    !sample ? '正在检测' : sample.httpsMs === null ? '代理未确认' : '代理可达'
  return <button className="mode" onClick={open} title={sample
    ? 'www.google.com · ' + clock(sample.at) + ' · Ping ' + (sample.ping ? '成功' : '未响应')
    : '查看 sing-box 设置'}><Activity size={14}/>sing-box · {label}</button>
}

export default function App() {
  if (!desktop) return <main className="browser-notice"><section className="panel">
    <Brand/><h1>请打开桌面应用</h1>
    <p>网络拓扑和 OpenConnect 需要本机系统服务。请打开 {macOS ? 'NetDock.app' : 'netdock.exe'}。</p>
  </section></main>
  return <Dashboard/>
}

function Dashboard() {
  const [page, setPage] = useState<Page>('overview')
  const [openSingBox, setOpenSingBox] = useState(false)
  const [ruleFocus, setRuleFocus] = useState<RuleFocus>()
  const diagnostics = useDiagnostics()
  const { entries: events, record, session, phase, policy, reachability } = diagnostics
  const [nic, select] = useState('')
  const network = useNetwork()
  const { interfaces } = network
  const selected = interfaces.find(n => n.id === nic)
    ?? interfaces.find(n => /^(以太网|无线网络)/.test(n.name))
    ?? interfaces.find(n => !n.name.includes('回环')) ?? interfaces[0]
  const latest = network.history.at(-1)
  const lastState = useRef('')
  const state = network.warning || (latest ? interfaces.map(n => n.name).join('、') || '未发现网络接口' : '')
  useEffect(() => {
    if (state && state !== lastState.current) {
      lastState.current = state
      record(`接口状态：${state}`, network.warning ? 'warn' : 'info')
    }
  }, [state])
  function go(next: Page) {
    setOpenSingBox(false)
    setRuleFocus(undefined)
    setPage(next)
    window.scrollTo(0, 0)
  }
  const traffic = <Traffic {...network} interfaces={interfaces} selected={selected} select={select}/>
  const adapters = <section className="panel adapters">
    <div className="panel-head"><h2>网络接口</h2><small>{interfaces.length} 个接口</small></div>
    <div className="adapter-list">{interfaces.map(item => <button key={item.id} className="row" aria-pressed={item.id === selected?.id} onClick={() => select(item.id)}>
      <span className="mark proxy"><Wifi size={18}/></span><b className="grow">{item.name}</b><small><span>↓ {rate(item.rxBps).join(' ')}</span> <span>↑ {rate(item.txBps).join(' ')}</span></small>
      {item.id === selected?.id ? <Check className="blue" size={17}/> : <ChevronRight className="end"/>}
    </button>)}</div>
    <button className="link" onClick={() => go('network')}>查看网络拓扑<ChevronRight size={15}/></button>
  </section>
  const timeline = <section className="panel events"><div className="panel-head"><h2>最近事件</h2>
    <button className="link" onClick={() => go('events')}>诊断日志<ChevronRight size={15}/></button>
  </div>{events.slice(0, 4).map((event, i) => <div className="row" key={i}><time>{clock(event.time)}</time><span className={`tag ${event.level}`}>{event.source}</span>{event.message}</div>)}
    {!events.length && <p>暂无事件</p>}</section>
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
          {page === 'overview' && <ProxyStatus open={() => {go('apps'); setOpenSingBox(true)}}/>}
          {page !== 'network' && <span className="sampling">{network.warning ? '等待采样' : latest ? `更新于 ${clock(latest.sampledAt)}` : '等待更新'}</span>}
          <span className="mode"><Monitor size={15}/>本机</span>
        </div>
      </header>
      {phase === 'stopping' && <div className="oc-setup" role="status">正在停止受管连接，等待客户端清理。请取消尚未处理的认证弹窗。</div>}
      {phase === 'stopFailed' && <div className="oc-setup" role="alert">清理尚未完成，NetDock 已保留在{tray}。请取消验证弹窗、查看诊断日志，再重试断开或退出。</div>}
      {page === 'overview' && <>
        <div className="first-row live">{traffic}{adapters}</div>
        <UsagePanel/>
        {timeline}
      </>}
      {page === 'network' && <Topology open={focus => {go('apps'); setOpenSingBox(true); setRuleFocus(focus)}}/>}
      {page === 'apps' && <ApplicationCenter ruleFocus={ruleFocus} openSingBox={openSingBox} record={record} phase={phase} reachability={reachability} session={session} logs={() => go('events')}/>}
      {page === 'events' && <LogCenter {...diagnostics}/>}
      {page === 'settings' && <section className="panel"><div className="panel-head"><h2>运行与隐私</h2></div>
        <div className="row">关闭窗口<b>隐藏到{tray}，继续管理连接</b></div>
        <div className="row">从{tray}退出<b>先停止托管代理和 VPN，不影响外部实例</b></div>
        <div className="row">OpenConnect 运行策略<b>{policies[policy]} · {phases[phase]}</b></div>
        <div className="row">数据来源<b>本机接口与托管服务</b></div>
        <div className="row">采样周期<b>2 秒</b></div>
        <div className="row">诊断日志<b>CLI 512 行 · 应用 200 条 · 后台 128 条</b></div>
        <button className="row" onClick={() => go('apps')}>OpenConnect 连接方案与凭据<ChevronRight size={16}/></button>
        <p className="note">总览流量统计在本机按天保存 30 天，可随时清空。诊断日志仅保留在内存中，可手动清空。关闭窗口不会停止托管。彻底退出时会先断开托管连接；若未确认清理完成，程序继续驻留。连接方案和授权的凭据保存在{credentialStore}，可在应用中心删除。</p>
      </section>}
    </main>
  </div>
}
