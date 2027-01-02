import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Copy, Pause, Play, Search, Trash2 } from 'lucide-react'
import { clock } from './model'
import type { Instance, Phase, Policy, Reachability } from './readiness'
import './logs.css'

export interface LogEntry {
  time: number
  source: '网络' | '应用' | '系统' | 'OpenConnect'
  level: 'info' | 'warn' | 'error'
  message: string
}
interface Report { reachability: Reachability; phase: Phase; policy: Policy; session: string | null; entries: Omit<LogEntry, 'source'>[] }
const levels = { info: '信息', warn: '警告', error: '错误' }

export function useDiagnostics() {
  const [local, setLocal] = useState<LogEntry[]>(() => [{ time: Date.now(), source: '系统', level: 'info', message: '已启动本机网络监控' }])
  useEffect(() => { void invoke('sync_events',{entries:local}).catch(()=>{}) }, [local])
  const [report, setReport] = useState<Report>({ reachability: 'unknown', phase: 'checking', policy: 'manual', session: null, entries: [] })
  const [unavailable, setUnavailable] = useState(false)
  const generation = useRef(0)
  const last = useRef<Instance | null>(null)
  const clearing = useRef(false)
  async function refresh(clear = false) {
    if (clearing.current) return
    if (clear) clearing.current = true
    const request = ++generation.current
    try {
      const data = await invoke<Report>('openconnect_report', { clear })
      if (generation.current !== request) return
      setReport(data)
      if (clear) setLocal([])
      setUnavailable(false)
    } catch {
      if (generation.current === request) {
        setReport(previous => ({ ...previous, session: null, reachability: 'unknown' }))
        setUnavailable(true)
      }
    } finally { if (clear) clearing.current = false }
  }
  useEffect(() => {
    let closed = false
    let pending = false
    async function observe() {
      if (pending) return
      pending = true
      const value = await invoke<Instance>('openconnect_instance').catch(() => 'unknown' as const)
      pending = false
      if (closed || last.current === value) return
      const labels = { gui: '外部 GUI 运行中', cli: 'CLI 运行中', both: '检测到多个客户端', idle: '未检测到运行中的客户端', unknown: '无法读取客户端状态' }
      record('OpenConnect · ' + labels[value], value === 'unknown' || value === 'both' ? 'warn' : 'info')
      last.current = value
    }
    void refresh()
    void observe()
    const timer = window.setInterval(() => { if (!document.hidden) void refresh() }, 1500)
    const processTimer = window.setInterval(observe, 3000)
    return () => { closed = true; ++generation.current; clearInterval(timer); clearInterval(processTimer) }
  }, [])
  function record(message: string, level: LogEntry['level'] = 'info') {
    const source = message.startsWith('OpenConnect · ') ? 'OpenConnect' : message.startsWith('接口状态：') ? '网络' : '应用'
    const entry: LogEntry = { time: Date.now(), level, source, message: message.replace(/^OpenConnect · /, '') }
    setLocal(old => [entry, ...old].slice(0, 200))
  }
  const remote = report.entries.map((e): LogEntry => ({ source: 'OpenConnect', time: e.time, level: e.level, message: e.message }))
  const entries = [...remote, ...local].sort((a, b) => b.time - a.time)
  return { entries, reachability: report.reachability ?? 'unknown', session: report.session, phase: report.phase, policy: report.policy, unavailable, record, clear: () => refresh(true) }
}

type Diagnostics = Pick<ReturnType<typeof useDiagnostics>, 'entries' | 'clear' | 'unavailable'>
interface CliLine { sequence: number; time: number; stream: 'stdout' | 'stderr'; message: string }

export function LogCenter(props: Diagnostics) {
  const [cli, setCli] = useState(true)
  return <section className="panel logs">
    <div className="log-switch">
      <button className={cli ? 'primary' : 'secondary'} aria-pressed={cli} onClick={() => setCli(true)}>OpenConnect CLI</button>
      <button className={!cli ? 'primary' : 'secondary'} aria-pressed={!cli} onClick={() => setCli(false)}>NetDock 事件</button>
    </div>
    <LogView key={String(cli)} {...props} cli={cli}/>
  </section>
}

function LogView({ entries, clear, unavailable, cli }: Diagnostics & { cli: boolean }) {
  const [output, setOutput] = useState<CliLine[]>([])
  const [failed, setFailed] = useState(false)
  const [snapshot, freeze] = useState<(LogEntry | CliLine)[] | null>(null)
  const [source, setSource] = useState('')
  const [level, setLevel] = useState('')
  const [search, setSearch] = useState('')
  const [copied, setCopied] = useState(false)
  const [fallback, setFallback] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [clearing, setClearing] = useState(false)
  const table = useRef<HTMLDivElement>(null)
  const generation = useRef(0)
  const paused = snapshot !== null
  useEffect(() => {
    if (!cli || paused || clearing) return
    const id = ++generation.current
    let timer: number
    async function poll() {
      try {
        if (!document.hidden) {
          const data = await invoke<CliLine[]>('openconnect_output', { clear: false })
          if (generation.current !== id) return
          setOutput(data.reverse())
          setFailed(false)
        }
      } catch { if (generation.current === id) setFailed(true) }
      if (generation.current === id) timer = window.setTimeout(poll, 1000)
    }
    void poll()
    return () => { ++generation.current; window.clearTimeout(timer) }
  }, [cli, paused, clearing])
  const live = cli ? output : entries
  const query = search.trim().toLowerCase()
  const shown = (snapshot ?? live).filter(e => (!source || ('stream' in e ? e.stream : e.source) === source)
    && (!level || ('level' in e && e.level === level)) && e.message.toLowerCase().includes(query))
  const last = shown.at(-1)
  const tail = last && 'sequence' in last ? last.sequence : null
  useEffect(() => {
    if (cli && !paused && table.current) table.current.scrollTop = table.current.scrollHeight
  }, [cli, paused, tail])
  async function clearView() {
    setConfirm(false)
    setClearing(true)
    ++generation.current
    try {
      if (cli) {
        const data = await invoke<CliLine[]>('openconnect_output', { clear: true })
        setOutput(data.reverse())
        setFailed(false)
      } else await clear()
      freeze(null)
      setFallback('')
    } catch { setFailed(true) }
    finally { setClearing(false) }
  }
  async function copy() {
    const data = shown.map(e => 'stream' in e ? e.message :
      `${new Date(e.time).toISOString()} [${e.source}] [${levels[e.level]}] ${e.message}`).join('\n')
    try {
      await navigator.clipboard.writeText(data)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch { setFallback(data) }
  }
  return <>
    <div className="panel-head"><h2>{paused ? '已暂停显示' : '实时记录'} · {shown.length} 条</h2>
      <div className="log-actions">
        <button className="secondary" onClick={() => freeze(paused ? null : live)}>{paused ? <Play size={14}/> : <Pause size={14}/>}{paused ? '恢复' : '暂停'}</button>
        <button className="primary" disabled={!shown.length} onClick={copy}><Copy size={14}/>{copied ? '已复制' : cli ? '复制原文' : '复制事件'}</button>
        {confirm ? <><button className="link" onClick={clearView}>确认清空</button>
          <button className="link" onClick={() => setConfirm(false)}>取消</button></> :
          <button className="icon" disabled={clearing} title="清空当前日志" aria-label="清空当前日志" onClick={() => setConfirm(true)}><Trash2 size={16}/></button>}
      </div>
    </div>
    <div className="log-tools"><label><Search size={16}/><input type="search" aria-label="搜索日志" placeholder="搜索日志内容" value={search} onChange={e => setSearch(e.target.value)}/></label>
      <select aria-label="日志来源" value={source} onChange={e => setSource(e.target.value)}><option value="">全部来源</option>{(cli ? ['stdout', 'stderr'] : ['OpenConnect', '网络', '应用', '系统']).map(s => <option key={s}>{s}</option>)}</select>
      {!cli && <select aria-label="日志级别" value={level} onChange={e => setLevel(e.target.value)}><option value="">全部级别</option>{Object.entries(levels).map(([id, text]) => <option value={id} key={id}>{text}</option>)}</select>}
    </div>
    <p className="note">{cli ? '最近 512 行，按接收顺序显示。stderr 也包含正常连接信息。复制内容含实际网络地址，分享前请检查。' : '这里只显示 NetDock 的状态与诊断事件。'}</p>
    {(cli ? failed : unavailable) && <p role="alert">{cli ? '无法读取 CLI 输出。' : '后台诊断通道不可用，正在重试。暂时无法确认托管状态。'}</p>}
    {fallback && <div><p>无法写入剪贴板，请手动复制。</p><textarea readOnly onFocus={e => e.target.select()} value={fallback}/><button className="link" onClick={() => setFallback('')}>收起</button></div>}
    <div ref={table} className={cli ? 'log-table cli-output' : 'log-table'}>
      <div className="log-line"><b>本地时间</b>{!cli && <b>级别</b>}<b>来源</b><b>内容</b></div>
      {shown.map((e, i) => 'stream' in e ? <div className="log-line" key={e.sequence}>
        <time title={new Date(e.time).toLocaleString()}>{clock(e.time)}</time><span>{e.stream}</span><code>{e.message}</code>
      </div> : <div className="log-line" key={i}><time title={new Date(e.time).toLocaleString()}>{clock(e.time)}</time>
        <span className={"tag " + e.level}>{levels[e.level]}</span><span>{e.source}</span><span>{e.message}</span></div>)}
      {!shown.length && <p className="empty">{cli && !output.length && !paused ? '等待托管 CLI 输出。旧版或外部启动的连接没有历史输出。' : '暂无符合条件的日志'}</p>}
    </div>
  </>
}
