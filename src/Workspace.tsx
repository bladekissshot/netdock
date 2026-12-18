import { useEffect, useRef, useState } from 'react'
import { Check, ChevronRight, CircleHelp, Coffee, BriefcaseBusiness, Gamepad2, KeyRound, X } from 'lucide-react'
import { clientIds, clients, managed, nativeChoice, routeFor, sceneIds, scenes, serviceIds, services, type Managed, type Profile, type Routes, type Running, type Service } from './model'
import { Mark, Status } from './Topology'

export function ServiceList({ running, open, more }: {
  running: Running; open: (id: Service) => void; more?: () => void
}) {
  return <section className="panel service-panel">
    <div className="panel-head"><h2>网络服务</h2>{more && <button className="link" onClick={more}>全部应用<ChevronRight size={15}/></button>}</div>
    <div className="list">{serviceIds.map(id => <button key={id} className="row" onClick={() => open(id)}>
      <Mark id={id}/><div className="grow"><b>{services[id].name}</b><small>{services[id].kind}</small></div>
      <Status active={running[id]} name={services[id].status}/><ChevronRight className="end"/>
    </button>)}</div>
  </section>
}

interface Login { saved: boolean; automatic: boolean }
function Toggle({ label, checked, change, disabled }: { label: string; checked: boolean; change: () => void; disabled?: boolean }) {
  return <button className="row" role="switch" aria-checked={checked} onClick={change} disabled={disabled}>{label}<span className="switch"/></button>
}
export function ServiceDialog({ id, enabled, close, running, switchService, routes, login, updateLogin }: {
  id: Service; enabled: boolean; close: () => void; running: Running; switchService: () => void; routes: Routes
  login: Login; updateLogin: (value: Login) => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  const linked = clientIds.filter(client => routeFor(client, routes) === id)
  return <dialog ref={ref} aria-label={services[id].name} onCancel={close} onClick={e => { if (e.target === e.currentTarget) close() }}>
    <div className="dialog-content">
      <div className="panel-head"><Mark id={id}/><h2>{services[id].name}</h2><button className="icon" aria-label="关闭" onClick={close}><X size={18}/></button></div>
      <div className="row">服务状态<Status name={services[id].status} active={running[id]}/></div>
      <div className="row">预期出口<b>{services[id].exit}</b></div>
      {linked.map(client => <div className="row" key={client}>{clients[client]}<small>{!running[id] ? '等待中' : client === 'browser' || client === 'anti' ? '已观测到入口连接' : '仅配置绑定'}</small></div>)}
      <p>模拟数据 · {running[id] ? '服务运行不代表已验证最终出口。' : '依赖未就绪，不会自动切换到其他网络。'}</p>
      {!enabled && <p>{id === 'game' ? '关联模式 · 未接入控制 API，不能直接启停。' : '配置正在编辑或已冻结，请前往应用中心处理。'}</p>}
      {id === 'vpn' && enabled && <div className="credentials">
        <h3><KeyRound size={16}/>凭据与登录</h3>
        <Toggle label="保存凭据" checked={login.saved} change={() => updateLogin({ saved: !login.saved, automatic: false })}/>
        <Toggle label="自动登录" disabled={!login.saved} checked={login.automatic} change={() => updateLogin({ ...login, automatic: !login.automatic })}/>
        <small>仅演示授权流程，不读取或保存真实凭据。接入系统安全存储后，额外验证仍在原客户端完成。</small>
      </div>}
      <div className="actions"><button className="secondary" onClick={close}>关闭</button>{enabled && <button className="primary" onClick={switchService}>{running[id] ? '模拟停止' : '模拟启动'}</button>}</div>
    </div>
  </dialog>
}

export function Profiles({ running, available, routes, change, open }: {
  running: Running; available: (id: Service) => boolean; routes: Routes; change: (key: Profile, route: Routes[Profile]) => void; open: (id: Service) => void
}) {
  return <section className="panel">
    <div className="panel-head"><h2>关联应用 · 模拟 API 配置切换</h2></div>
    {(['codex', 'claude'] as const).map(id => <div className="row" key={id}>
      <Mark id={id}/><div className="grow"><b>{clients[id]}</b><small>{services[routes[id]].name} · {!available(routes[id]) ? '配置锁定' : running[routes[id]] ? '网络已就绪' : '等待网络'}</small></div>
      <div className="segmented">{(['proxy', 'vpn'] as const).map(route => <button key={route} aria-pressed={routes[id] === route}
        disabled={!running[route] || !available(route) || !available(routes[id])} onClick={() => change(id, route)}>{nativeChoice[route]}</button>)}</div>
    </div>)}
    <div className="row"><Mark id="anti"/><div className="grow"><b>Antigravity</b><small>账号由原客户端管理</small></div>
      <button className="link" onClick={() => open('rules')}>查看网络绑定 <ChevronRight size={15}/></button></div>
    <p className="note"><CircleHelp size={16}/>订阅依赖 v2rayN，工作 API 依赖 OpenConnect。演示切换不会修改客户端或转发请求。</p>
  </section>
}

const sceneIcons = { daily: Coffee, work: BriefcaseBusiness, play: Gamepad2 }
export function Scenes({ running, locked, apply }: { running: Running; locked: Managed[]; apply: (key: keyof typeof scenes) => void }) {
  const [selection, select] = useState<keyof typeof scenes>('work')
  const plan = scenes[selection]
  const changed = managed.some(id => plan[id] !== running[id])
  return <>
    <div className="scenes">{sceneIds.map(id => {
      const Icon = sceneIcons[id]
      return <button key={id} aria-pressed={selection === id} className="panel" onClick={() => select(id)}><Icon/>{scenes[id].name}{selection === id && <Check size={18}/>}</button>
    })}</div>
    <section className="panel"><div className="panel-head"><h2>变更预览</h2><button className="primary" disabled={!changed || locked.length > 0} onClick={() => apply(selection)}>{changed ? '模拟应用场景' : '已是当前状态'}</button></div>
      {locked.length > 0 && <p role="alert">{locked.map(id => services[id].name).join('、')} 的配置正在编辑或已冻结，请先在应用中心完成处理。</p>}
      {managed.map(id => <div className="row" key={id}><Mark id={id}/><b className="grow">{services[id].name}</b>
        <span>{plan[id] === running[id] ? '不变' : plan[id] ? '将启动' : '将停止'}</span></div>)}
      <p className="note">网易 UU 为关联应用，未接入控制 API。场景不会直接启停它。</p>
    </section>
  </>
}
