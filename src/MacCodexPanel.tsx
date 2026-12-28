import { useEffect, useRef, useState } from 'react'
import { ArrowRightLeft, RefreshCw } from 'lucide-react'
import { codex, type CodexView } from './codex'

type Mode = Pick<CodexView, 'mode' | 'running' | 'backup'> & { client?: 'ChatGPT' | 'Codex' }
type Target = 'subscription' | 'api'

export function MacCodexPanel() {
  const [view, setView] = useState<Mode>()
  const [waiting, setWaiting] = useState<Target>()
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const executing = useRef(false)
  const subscribed = view?.mode === 'subscription'
  const available = view?.mode === 'api' || (subscribed && view?.backup)

  async function refresh() {
    setBusy(true)
    try {
      setView(await codex('view'))
      setMessage('')
    } catch {
      setView(undefined)
      setMessage('请核对本机 Codex 配置文件与权限。')
    } finally {
      setBusy(false)
    }
  }
  useEffect(() => { void refresh() }, [])

  async function switchMode(target: Target, client?: Mode['client']) {
    if (executing.current) return
    executing.current = true
    setBusy(true)
    setWaiting(undefined)
    try {
      const next = await codex(target)
      setView(next)
      let result = next.mode === 'subscription'
        ? '已切换到订阅，请按官方提示登录并新建对话。'
        : '已恢复公司 API，请确认 VPN 在线并新建对话。'
      if (client) {
        try {
          setView(await codex(client === 'ChatGPT' ? 'openChatGPT' : 'openCodex'))
        } catch {
          result += ' 请手动重新打开客户端。'
        }
      }
      setMessage(result)
    } catch (error) {
      setMessage(typeof error === 'string' ? error : '切换失败，请刷新状态。')
    } finally {
      executing.current = false
      setBusy(false)
    }
  }

  // Queue only while this panel is open. Recheck before writing even if
  // the last status said the desktop was closed.
  useEffect(() => {
    if (!waiting) return
    let cancelled = false
    let client = view?.client
    let timer: number
    const until = Date.now() + 180000
    async function poll(target: Target) {
      try {
        const current: Mode = await codex('view')
        if (cancelled) return
        setView(current)
        if (current.mode !== (target === 'api' ? 'subscription' : 'api') || Date.now() > until) {
          setWaiting(undefined)
          setMessage('配置已变化或等待已超时，请重新选择。')
        } else if (current.running) {
          client ??= current.client
          timer = window.setTimeout(() => void poll(target), 1000)
        } else {
          await switchMode(target, client)
        }
      } catch {
        if (!cancelled) {
          setWaiting(undefined)
          setMessage('无法核对客户端状态，请刷新后重试。')
        }
      }
    }
    void poll(waiting)
    return () => { cancelled = true; window.clearTimeout(timer) }
  }, [waiting])

  return <div className="section-block">
    <div className="row">
      <h3 className="grow">{subscribed ? 'ChatGPT 订阅' : view?.mode === 'api' ? '公司 API' : '待核对配置'}</h3>
      <button className="link" disabled={busy || !!waiting} onClick={refresh}><RefreshCw size={14}/>刷新</button>
    </div>
    <p>{subscribed ? '切回公司 API 时恢复本机服务商设置，桌面应用走直连，内网交给 VPN。'
      : '订阅模式使用固定 ISP。切换前核对 TUN 和实际出口，备份公司 API 配置。首次使用需在官方客户端登录。'}</p>
    {view && <p>桌面端{view.running ? '正在运行' : '已退出'} · {view.backup ? '已有公司 API 备份' : '尚无公司 API 备份'}</p>}
    {waiting ? <>
      <p role="status">请保存工作，在 ChatGPT 和 Codex 中按 ⌘Q 退出。保持本页面打开，3 分钟内退出将自动切换并重新打开客户端。</p>
      <button className="secondary" onClick={() => setWaiting(undefined)}>取消等待</button>
    </> : <button className="primary" disabled={busy || !available} onClick={() => {
        setMessage('')
        setWaiting(subscribed ? 'api' : 'subscription')
      }}>
      <ArrowRightLeft size={15}/>{busy ? '处理中…' : subscribed ? '切回公司 API' : '切换到 ChatGPT 订阅'}
    </button>}
    {message && <p role="status">{message}</p>}
  </div>
}
