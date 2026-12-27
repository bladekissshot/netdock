import { useEffect, useRef, useState } from 'react'
import {
  Activity, ArrowRightLeft, Building2, CheckCircle2, ChevronDown, ChevronRight,
  CircleAlert, CircleDashed, FileCog, Globe2, LoaderCircle, RefreshCw, Waypoints,
  type LucideIcon,
} from 'lucide-react'
import { codex, type CodexAction, type CodexView } from './codex'
import './codex.css'

type Props = { record: (message: string) => void; openProxy: () => void }
type Operation = Exclude<CodexAction, 'view' | 'cancel'>
const processing = {
  api: '正在恢复公司 API',
  subscription: '正在准备 ChatGPT 订阅',
  check: '正在预检本机配置与网络',
}
const actions = { api: '恢复公司 API', subscription: '切换到 ChatGPT 订阅', check: '网络预检' }
const names = { api: '公司 API', subscription: 'ChatGPT 订阅', unknown: '无法确认配置' }

function CheckRow({ icon: Icon, name, detail, result, pass = '通过', fail = '未通过' }: {
  icon: LucideIcon; name: string; detail: string; result: boolean | null; pass?: string; fail?: string
}) {
  const Badge = result === null ? CircleDashed : result ? CheckCircle2 : CircleAlert
  return <div className="cx-item">
    <Icon size={17} aria-hidden/>
    <div className="grow"><b>{name}</b><small>{detail}</small></div>
    <span className={result === null ? '' : result ? 'cx-ok' : 'cx-warn'}>
      <Badge size={14} aria-hidden/>{result === null ? '未检测' : result ? pass : fail}
    </span>
  </div>
}

export function CodexPanel({ record, openProxy }: Props) {
  const [view, setView] = useState<CodexView>()
  const [pending, setPending] = useState<Operation>()
  const [cancelling, setCancelling] = useState(false)
  const [error, setError] = useState('')
  const [stale, setStale] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const generation = useRef(0)
  const command = useRef(false)
  const busy = !!pending || !!view?.busy
  const disabled = !view || busy || stale || view.readOnly

  // Read progress independently of the long command, including after reopening
  // the panel. A poll that started before a command finished cannot override it.
  useEffect(() => {
    let closed = false
    let reading = false
    async function poll() {
      if (closed || reading || document.hidden) return
      reading = true
      const id = generation.current
      try {
        const next = await codex('view')
        if (closed || id !== generation.current) return
        setView(next)
        setStale(false)
        if (!next.busy) setCancelling(false)
      } catch {
        if (!closed && id === generation.current) setStale(true)
      } finally { reading = false }
    }
    const first = window.setTimeout(poll, busy ? 350 : 0)
    const timer = window.setInterval(poll, busy ? 900 : 5000)
    document.addEventListener('visibilitychange', poll)
    return () => {
      closed = true
      window.clearTimeout(first)
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', poll)
    }
  }, [busy, refresh])

  async function run(action: Operation) {
    if (disabled || command.current) return
    command.current = true
    ++generation.current
    setError('')
    setCancelling(false)
    setPending(action)
    try {
      const next = await codex(action)
      setView(next)
      setStale(false)
      // Keep event text independent of any server or browser output.
      record('Codex · ' + actions[action] + (next.error ? '未完成' : next.busy ? '已提交' : '已结束'))
    } catch {
      setError('操作未完成。请刷新状态，确认当前配置后再试。')
      record('Codex · ' + actions[action] + '未完成')
    } finally {
      ++generation.current
      command.current = false
      setPending(undefined)
      setCancelling(false)
    }
  }

  async function cancel() {
    if (!view?.busy || !view.cancellable || cancelling) return
    const id = ++generation.current
    setCancelling(true)
    try {
      const next = await codex('cancel')
      if (generation.current !== id) return
      ++generation.current
      setView(next)
      if (!next.busy) setCancelling(false)
    } catch {
      if (generation.current !== id) return
      setCancelling(false)
      setError('尚未确认取消，请核对切换进度。')
    }
  }

  const mode = stale || !view ? 'unknown' : view.mode
  const subscribed = mode === 'subscription'
  const Icon = subscribed ? Globe2 : mode === 'api' ? Building2 : FileCog
  const issue = stale ? '无法读取本机状态，请刷新后重试。' : error || (!busy && view?.error)
  const progress = view?.busy ? view.phase : pending ? processing[pending] : ''
  const canRestore = subscribed && !!view?.backup
  const unverified = !busy && subscribed && (!view?.verified || !view.network || view.isp !== true)

  return <div className="cx-panel">
    <div className="cx-banner">
      <span className="cx-symbol"><Icon size={22} aria-hidden/></span>
      <div className="grow">
        <small>新对话默认配置</small>
        <strong>{!view && !stale ? '读取配置中…' : names[mode]}</strong>
      </div>
      {mode !== 'unknown' && (!subscribed || canRestore) &&
        <button className="primary" disabled={disabled} onClick={() => run(subscribed ? 'api' : 'subscription')}>
          <ArrowRightLeft size={15} aria-hidden/>{subscribed ? '切回公司 API' : '切换到 ChatGPT 订阅'}{view?.running && ' 并重启'}
        </button>}
    </div>
    {busy && <div className="cx-feedback">
      <LoaderCircle size={17} className="cx-spinner" aria-hidden/>
      <div className="grow" role="status">
        <b>{cancelling ? '正在取消，请稍候…' : progress || '正在切换配置…'}</b>
        {view?.busy && view.notice && <small>{view.notice}</small>}
      </div>
      {view?.busy && view.cancellable &&
        <button className="secondary" disabled={cancelling} onClick={cancel}>取消</button>}
    </div>}
    {issue ? <div className="cx-feedback cx-warning" role="alert">
      <CircleAlert size={16} aria-hidden/><span>{issue}</span>
    </div> : !busy && view && (view.notice || view.readOnly || mode === 'unknown' || (subscribed && !view.backup)) &&
      <div className="cx-feedback" role="status">
        {view.readOnly ? '请在打包后的 NetDock 桌面应用中切换配置。' :
          view.notice || (mode === 'unknown' ? '请检查 Codex 的 config.toml，再刷新状态。' : '未找到公司配置备份，无法直接切回 API。')}
      </div>}
    {view && !view.readOnly && !busy && mode !== 'unknown' && <div className="cx-guidance">
      {view.running && <p className="cx-caution">切换或重新核验会请求关闭并重启 Codex 桌面端。请先保存工作、等待运行中的任务结束。</p>}
      {view.ispBypass ? <p className="cx-caution">ISP 已熔断，固定入口和原 ISP 流量改走 Proxy。核验或切换订阅前，请在 sing-box「订阅」取消熔断。</p>
        : unverified && <p className="cx-caution">订阅配置或出口尚未核验，请先重新核验再使用订阅。</p>}
      <p>{subscribed ? '切回时只检查公司 VPN 和 TLS，无需固定 ISP 或普通代理能出网。切回后 Codex 其余公网请求走普通 Proxy。下次使用订阅可能需要重新登录。' :
        '切换会备份公司配置并启用应用 TUN，可能重启 sing-box 并弹出 Windows 授权。需要登录时，请在专用浏览器中完成验证。'}</p>
      <p>{!view.ispBypass && '网页版 ChatGPT 优先走固定 ISP。'}网络策略对整个 Codex 生效，旧对话仍沿用原服务商，请在切换后使用新对话。</p>
      {mode === 'api' && <button className="link" disabled={disabled} onClick={() => run('api')}>
        <RefreshCw size={14} aria-hidden/>重新核验公司 API 并同步网络
      </button>}
      {subscribed && <button className="link" disabled={disabled} onClick={() => run('subscription')}>
        <RefreshCw size={14} aria-hidden/>重新核验订阅并打开新对话
      </button>}
    </div>}

    <div className="cx-title">
      <h3 className="grow">网络与配置检查</h3>
      <button className="icon" aria-label="刷新 Codex 状态" title="刷新状态" onClick={() => {
        setError('')
        setRefresh(n => n + 1)
      }}><RefreshCw size={16} aria-hidden/></button>
      <button className="secondary" disabled={disabled} onClick={() => run('check')}>
        <Activity size={15} aria-hidden/>一键预检
      </button>
    </div>
    {view && !stale && <>
      <CheckRow icon={Building2} name="公司 API" detail="公司网络与 TLS 连接" result={view.company}/>
      <CheckRow icon={Globe2} name="日本静态 ISP" detail={view.ispBypass ? '已熔断，固定入口走 Proxy' : '网页版 ChatGPT 和订阅使用的固定入口'} result={view.isp}/>
      {mode === 'api' && <CheckRow icon={Globe2} name="普通 Proxy" detail="公司模式下 Codex 的公网出口" result={view.proxy}/>}
      <CheckRow icon={Waypoints} name="Codex 应用分流" detail={subscribed ? (view.ispBypass ? 'ISP 熔断中，订阅出口改走 Proxy' : '桌面端、Skydive 和内置运行时走固定 ISP') : '公司网关走 VPN，公网走普通 Proxy'}
        result={view.network} pass="已加载" fail="未加载"/>
      {mode !== 'unknown' && <CheckRow icon={FileCog} name="命令行代理" detail={subscribed ? '支持代理环境变量的工具使用固定入口' : '工具使用普通代理，绕过公司 API 网关'}
        result={view.tools} pass="配置匹配" fail="待核对"/>}
      <div className="cx-links">
        <small>预检不修改配置。检测结果只反映检查时的状态。</small>
        <button className="link" disabled={busy} onClick={openProxy}>查看 sing-box<ChevronRight size={14}/></button>
      </div>
      <details className="cx-details">
        <summary>
          <FileCog size={17} aria-hidden/><b className="grow">config.toml 与客户端</b>
          <small>{view.backup ? '已有公司配置备份' : '尚无公司配置备份'}</small>
          <ChevronDown size={15} aria-hidden/>
        </summary>
        <dl>
          <div><dt>当前配置核验</dt><dd>{view.verified && !busy ? '已核验' : '待核验'}</dd></div>
          <div><dt>桌面客户端</dt><dd>{view.running ? '运行中' : '未运行'}</dd></div>
          <div><dt>Codex CLI</dt><dd>{view.cli ? '已检测到' : '未检测到'}</dd></div>
          <div><dt>专用登录浏览器</dt><dd>{view.browser ? '可用' : '未检测到'}</dd></div>
        </dl>
        <p>切换或重新核验订阅时，NetDock 将上下文窗口设为 872,000 个 token。切回公司 API 时，恢复原有窗口和自动压缩设置。</p>
        <p>公司配置备份保存在 Codex 配置目录的 netdock/api.toml，可能含密钥，请勿外传。</p>
        <p>若命令行代理待核对，请在代理运行后重新核验当前模式。预检无法确认每个请求，忽略代理的外部程序和隧道退出后的流量可能直连。</p>
      </details>
    </>}
  </div>
}
