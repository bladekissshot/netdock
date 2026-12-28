import { macOS, credentialStore, tray } from './platform'
import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { LockKeyhole, RefreshCw } from 'lucide-react'
import { readiness, phases, policies, type Policy, type Phase, type ConnectionState, type Instance, type Reachability } from './readiness'
import ConnectionForm from './ConnectionForm'
import { newDraft, protocols, type Draft } from './ocProfile'
import './openconnect.css'

const instances: Record<Instance, string> = { idle: '无运行实例', gui: '外部 GUI 运行中', cli: 'CLI 运行中', both: '多个客户端运行中', unknown: '状态未知' }
type Action = { action: 'status' | 'authorize' | 'forget' } | { action: 'connect'; interactive: boolean } | { action: 'policy'; policy: Policy } | ({ action: 'save' } & Draft)

function CliRelease() {
  const [result, setResult] = useState('')
  const [loading, setLoading] = useState(false)
  async function check() {
    setLoading(true)
    try {
      const response = await fetch('https://gitlab.com/api/v4/projects/openconnect%2Fopenconnect/releases/permalink/latest', {
        credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: AbortSignal.timeout(8000),
      })
      if (!response.ok) throw new Error()
      const { tag_name: tag } = await response.json()
      if (typeof tag !== 'string' || !/^v?[0-9.]{1,32}$/.test(tag)) throw new Error()
      setResult('官方发行版：' + tag + '（非本机版本）')
    } catch {
      setResult('暂时无法查询发行版')
    } finally {
      setLoading(false)
    }
  }
  return <div className="app-buttons"><button type="button" disabled={loading} className="link" onClick={check}>
    {loading ? '查询中…' : '查询 CLI 发行版（GitLab）'}</button><small role="status">{result}</small></div>
}

function Checklist({ state }: { state: ConnectionState }) {
  const installed = state.installationError === null
  return <div className="oc-meta">
    <span>{macOS ? 'OpenConnect' : '标准 CLI 安装'}  <b className={installed ? 'ok' : 'warn'}>{installed ? '已检测' : '未就绪'}</b></span>
    {!macOS && <span>程序校验 <b>{!state.plan ? '未锁定' : state.pinned ? '与保存时一致' : '未通过'}</b></span>}
    <span>连接方案 <b>{state.plan ? '已保存' : '未配置'}</b></span>
    <span>现有实例 <b>{instances[state.instance]}</b></span>
  </div>
}

export function OpenConnect({ record, logs, session, phase, reachability }: {
  phase: Phase; reachability: Reachability
  record: (message: string, level?: 'info' | 'warn' | 'error') => void
  logs: () => void; session: string | null
}) {
  const [nextPolicy, setNextPolicy] = useState<Policy | null>(null)
  const [disconnecting, setDisconnecting] = useState<string | null>(null)
  const [stopNotice, setStopNotice] = useState('')
  const [state, setState] = useState<ConnectionState>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  const [editing, setEditing] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const seq = useRef(0)
  const lastInstance = useRef<Instance | undefined>(undefined)
  function observe(instance: Instance) {
    const previous = lastInstance.current
    if (previous !== instance) {
      setDisconnecting(null)
      setStopNotice('')
      if (previous === 'cli' && instance === 'idle') setError('')
    }
    lastInstance.current = instance
  }

  async function request(action: Action) {
    const current = ++seq.current
    setBusy(true)
    setError('')
    try {
      const request = action.action === 'status' || action.action === 'authorize' ? action : { ...action, revision: state?.revision ?? null }
      const data = await invoke<ConnectionState>('openconnect', { request })
      if (current !== seq.current) return
      observe(data.instance)
      setState(data)
      if (!(action.action === 'status' && editing && state?.revision === data.revision)) {
        setEditing(!data.plan)
      }
      setConfirm(false)
      setNextPolicy(null)
      if (action.action !== 'status' && data.notice) record(`OpenConnect · ${data.notice}`)
    } catch (reason) {
      if (current !== seq.current) return
      setError(typeof reason === 'string' && !reason.includes('invoke') ? reason : '操作未完成，请刷新后确认状态')
      if (action.action === 'status') setState(undefined)
      if (action.action === 'connect') {
        record('OpenConnect · 连接请求未完成，未自动重试', 'error')
        observe('unknown')
        setState(previous => previous && { ...previous, instance: 'unknown', notice: null })
      }
    } finally {
      if (current === seq.current) setBusy(false)
    }
  }
  useEffect(() => {
    void request({ action: 'status' })
    return () => { seq.current++ }
  }, [])

  // A process-only poll keeps the form intact, without repeatedly reading the vault.
  useEffect(() => {
    if (busy || !state) return
    const generation = seq.current
    let closed = false
    let pending = false
    const poll = async () => {
      if (pending || document.hidden) return
      pending = true
      const instance = await invoke<Instance>('openconnect_instance').catch(() => 'unknown' as const)
      pending = false
      if (closed || generation !== seq.current || instance === lastInstance.current) return
      observe(instance)
      setState(previous => previous && { ...previous, instance, notice: null })
    }
    const timer = window.setInterval(poll, 3000)
    window.addEventListener('focus', poll)
    return () => { closed = true; clearInterval(timer); window.removeEventListener('focus', poll) }
  }, [busy, !!state])

  const managed = state?.instance === 'cli' && !!session && !state.readOnly
  async function stop() {
    if (!managed || !session || session !== disconnecting) return
    setDisconnecting(null)
    try {
      await invoke('openconnect_disconnect', { session })
      setStopNotice('断开请求已提交，等待 CLI 正常退出。若有认证弹窗，请取消。')
    } catch {
      setError('无法确认这是当前受管连接，未强行断开，请刷新并检查诊断日志。')
      record('OpenConnect · 断开请求未完成', 'warn')
    }
  }
  const step = state && readiness(state, phase === 'stopping' ? 'unknown' : phase === 'starting' ? 'initializing' : reachability)
  const connected = step?.stage === 'connected'
  const transitioning = phase === 'stopping' || phase === 'starting' || phase === 'checking'
  const canStart = step?.stage === 'ready' && !editing && !confirm && !transitioning && !nextPolicy
  const header = <div className="oc-header">
    <div className="grow">
      <b role="status" className={connected ? 'oc-connected' : undefined}>{step?.label ?? (busy ? '正在核对本机状态…' : '暂时无法读取状态')}</b>
      {step?.hint && <small>{step.hint}</small>}
    </div>
    <button className="icon" aria-label="刷新 OpenConnect 状态" disabled={busy} onClick={() => request({ action: 'status' })}><RefreshCw size={16}/></button>
    <button className="link" onClick={logs}>日志</button>
    {managed && <button className="secondary danger" disabled={busy || transitioning} onClick={() => setDisconnecting(session)}>断开连接</button>}
    {state?.plan && !editing && state.instance !== 'cli' && <>
      {(!macOS || !state.plan.options.remember) && <button className={state.plan.options.remember ? 'secondary' : 'primary'} disabled={busy || !canStart} onClick={() => request({ action: 'connect', interactive: true })}>交互登录（动态码）</button>}
      {state.plan.options.remember && <button className="primary" disabled={busy || !canStart} onClick={() => request({ action: 'connect', interactive: false })}>一键连接</button>}
    </>}
  </div>
  const keychainAccess = macOS && (error || state?.notice || '').includes('授权钥匙串')
  const feedback = <>
    {state && !state.readOnly && <div className="oc-policy-summary"><span>策略：{policies[state.policy]}</span><b>{phases[phase]}</b>
      {phase === 'backoff' && <button className="link" disabled={busy} onClick={() => request({ action: 'policy', policy: 'manual' })}>改为手动，取消重试</button>}
      {phase === 'paused' && <span>手动发起一次连接即可恢复。</span>}
      {phase === 'blocked' && <span>请核对登录与现有连接，手动恢复。</span>}
    </div>}
    {managed && disconnecting === session && <div className="oc-confirm"><p>断开 VPN 将中断依赖公司网络的服务。确定继续？</p>
      <button className="secondary" onClick={() => setDisconnecting(null)}>取消</button><button className="secondary danger" onClick={stop}>确认断开</button></div>}
    {state?.instance === 'cli' && !connected && <p>{managed ? '关闭窗口只收起到' + tray + '。彻底退出 NetDock 会先断开这条托管连接。' : '外部连接仅供查看。请保留原客户端或终端。'}</p>}
    {keychainAccess && <button className="secondary" disabled={busy}
      onClick={() => request({ action: 'authorize' })}><LockKeyhole size={14}/>授权钥匙串</button>}
    {error ? <p role="alert">{error}</p> : managed && stopNotice ? <p role="status">{stopNotice}</p> : !connected && state?.notice && <p role="status">{state.notice}</p>}
  </>
  return <div className="oc">
    {header}{feedback}
    {state && <>
      <Checklist state={state}/>
      {state.installationError && <div className="oc-setup">
        {macOS ? <>
          <h3>检查 Homebrew 安装</h3>
          <p>确认 /opt/homebrew 或 /usr/local 下有 bin/openconnect 和 etc/vpnc/vpnc-script，再点刷新。</p>
        </> : <>
        <h3>先安装独立 CLI，保留现有 GUI</h3>
        <p>使用单位认可的 Windows x64 安装包，默认目录为 <code>C:\Program Files\OpenConnect</code>。不要覆盖 GUI，也不要只复制单个程序。</p>
        <p>完成后点右上角刷新。确认运行库、Wintun 和网络脚本齐全，再保存网关与凭据。保存不会连接。</p></>}
        {step?.stage !== 'install' && <p role="alert">{state.installationError}</p>}
      </div>}
      {state.plan && !editing && <div className="section-block">
        <div className="row">方案名称<b className="oc-target">{state.plan.options.name}</b></div>
        <div className="row">VPN 协议<span>{protocols[state.plan.options.protocol]}</span></div>
        <div className="row"><b>HTTPS 网关</b><span className="oc-target">{state.plan.target}</span></div>
        {state.plan.group && <div className="row">登录组<span>{state.plan.group}</span></div>}
        <div className="row">用户名<span className="oc-target">{state.username}</span></div>
        <div className="row">登录凭据<span>{state.plan.options.remember ? '静态密码已存入' + credentialStore : '每次交互输入，不保存密码'}</span></div>
        <div className="row">动态码<span>按网关提示验证，不保存</span></div>
        <div className="row">网络参数<span>重连 {state.plan.options.reconnectSeconds} 秒 · {state.plan.options.disableUdp ? '禁用 UDP' : '允许 UDP'}</span></div>
        <div className="oc-policy">
          <h3>运行策略</h3>
          <div className="app-buttons">{(Object.keys(policies) as Policy[]).map(id => <button key={id}
            className={state.policy === id ? 'primary' : 'secondary'} aria-pressed={state.policy === id}
            disabled={busy || state.readOnly || transitioning || phase === 'stopFailed' || confirm || (id !== 'manual' && (!state.plan?.options.remember || state.installationError !== null || state.pinned === false))}
            onClick={() => {
              if (id === state.policy) { setNextPolicy(null); return }
              if (id === 'maintain') setNextPolicy(id)
              else void request({ action: 'policy', policy: id })
            }}>{policies[id]}</button>)}</div>
          {nextPolicy && <div className="oc-confirm"><p>启用后会自动连接并在网络恢复时重试。确定保持连接？</p>
            <button className="secondary" onClick={() => setNextPolicy(null)}>取消</button><button className="primary" disabled={busy || transitioning} onClick={() => request({ action: 'policy', policy: nextPolicy })}>确认启用</button></div>}
          <p>{state.plan.options.remember ? macOS ? '选择常驻时保持连接后，NetDock 会在网络恢复时自动重连。' : '启动一次只在下次打开时尝试。保持连接仅在已建立的隧道因网络异常退出后有限重试，遇到认证问题会暂停。' : '启用启动连接或保持连接前，需先授权保存静态密码。'}</p>
          <p>手动断开会暂停本次自动操作，彻底退出再启动时按已保存策略执行。选择手动不会断开已有连接。{macOS ? '外部连接结束后，常驻模式会自动连接。' : '外部连接不托管、不补连。'}</p>
        </div>
        {managed && <p>若要修改或删除当前方案，请先正常断开托管连接。</p>}
        {confirm ? <div className="app-buttons"><button className="secondary" onClick={() => setConfirm(false)}>取消</button>
          <button className="primary" disabled={busy || state.readOnly} onClick={() => request({ action: 'forget' })}>确认删除方案及凭据</button></div>
          : <div className="app-buttons"><button className="secondary" disabled={busy || transitioning || managed || state.readOnly || state.installationError !== null} onClick={() => setEditing(true)}>修改方案与凭据</button>
            <button className="link" disabled={busy || transitioning || managed || state.readOnly} onClick={() => setConfirm(true)}>删除方案</button></div>}
      </div>}
      {editing && state.installationError === null && <ConnectionForm
        key={state.revision ?? 'new'} disabled={busy || state.readOnly}
        initial={state.plan ? { ...state.plan, username: state.username ?? '' } : newDraft()}
        save={value => request({ action: 'save', ...value })}
        cancel={state.plan ? () => { setEditing(false); setError('') } : undefined}/>}
      <div className="section-block"><h3><LockKeyhole size={16}/>安装与运行保护</h3>
        <p>{macOS ? 'NetDock 管理 OpenConnect 组件。点击一键连接，连通后可选择常驻时保持连接。' : '仅使用标准安装。CLI 变更后需重新核对来源并保存方案。首次切换请选择手动连接。'}</p>
        <p>已有实例不会重复启动或接管。仅对新版后台托管的连接提供断开按钮。</p>
        {!macOS && <CliRelease/>}
      </div>
    </>}
  </div>
}
