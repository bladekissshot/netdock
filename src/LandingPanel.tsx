import { useEffect, useRef, useState } from 'react'
import { Check, Plus, Trash2 } from 'lucide-react'
import { landingList, type Landing, type LandingEdit, type LandingAction } from './singbox'
import { TestLine, type LineTests } from './LineTests'

type Save = (action: LandingAction, input: LandingEdit | { id: string }) => Promise<void>
type Props = {
  save: Save; revision: number; running: boolean; bypass: boolean
  hop: string; hopName: string; tests: LineTests
}
function address({ server, port }: Pick<Landing, 'server' | 'port'>) {
  return (server.includes(':') ? '[' + server + ']' : server) + ':' + port
}
function message(e: unknown) {
  return typeof e === 'string' && !e.includes('invoke') ? e : 'ISP 地址操作失败，请重试。'
}

function Editor({ initial, save, close }: { initial?: Landing; save: Save; close: () => void }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [remove, setRemove] = useState(false)
  const [clearAuth, setClearAuth] = useState(false)
  const modal = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const el = modal.current!
    el.showModal()
    return () => el.close()
  }, [])
  async function submit(form: HTMLFormElement) {
    if (busy) return
    const values = new FormData(form)
    const read = (field: string) => String(values.get(field) ?? '')
    const id = initial?.id || ''
    setBusy(true)
    setError('')
    try {
      if (remove) await save('deleteLanding', { id })
      else await save('saveLanding', {
        id, name: read('name').trim(), server: read('server').trim(), port: Number(read('port')),
        expectedIp: read('expectedIp').trim() || null,
        username: read('username'), password: read('password'), clearAuth,
      })
      close()
    } catch (e) { setError(message(e)) }
    finally { setBusy(false) }
  }
  return <dialog className="sb-dialog sub-dialog" ref={modal} aria-labelledby="landing-title"
    onCancel={e => { e.preventDefault(); if (!busy) close() }}>
    <h2 id="landing-title">{remove ? '删除 ISP 地址' : initial ? '编辑 ISP 地址' : '添加 ISP 地址'}</h2>
    <form autoComplete="off" onSubmit={e => { e.preventDefault(); void submit(e.currentTarget) }}>
      <fieldset disabled={busy}>
        {remove && initial ? <p>确认从本机配置删除 {initial.name}（{address(initial)}）？</p> : <>
          <label>名称<input name="name" defaultValue={initial?.name} maxLength={96} placeholder="例如 日本 ISP 01"/></label>
          <div className="isp-address">
            <label>服务器地址<input required name="server" defaultValue={initial?.server} spellCheck={false} placeholder="IP 地址或网关域名"/></label>
            <label>SOCKS5 端口<input required name="port" type="number" min={1} max={65535} defaultValue={initial?.port ?? 1080}/></label>
          </div>
          <label>预期出口 IP<input name="expectedIp" defaultValue={initial?.expectedIp ?? ''} spellCheck={false} placeholder="网关域名必填，服务器为 IP 时默认使用该 IP"/></label>
          <label>用户名<input disabled={clearAuth} name="username" maxLength={255} spellCheck={false}/></label>
          <label>密码<input disabled={clearAuth} name="password" maxLength={255} type="password" autoComplete="new-password"/></label>
          {initial?.auth && <label className="sub-check"><input type="checkbox" checked={clearAuth}
            onChange={e => setClearAuth(e.target.checked)}/>清除原有认证，改用无认证连接</label>}
          <p>{initial?.auth ? '用户名和密码留空保留原认证。更换地址或端口时请重新填写或清除认证。' : '无需认证时，用户名和密码都留空。'}
            认证信息以明文保存在本机 profile.json 中，请勿外传。</p>
        </>}
        {error && <p role="alert">{error}</p>}
        <div className="sb-row">
          {!remove && initial && !initial.primary && !initial.live &&
            <button type="button" className="link isp-remove" onClick={() => { setError(''); setRemove(true) }}><Trash2 size={14}/>删除</button>}
          <button type="button" className="secondary" onClick={close}>取消</button>
          <button className="primary" type="submit">{busy ? '处理中…' : remove ? '确认删除' : '保存'}</button>
        </div>
      </fieldset>
    </form>
  </dialog>
}

export function LandingPanel({ save, revision, running, bypass, hop, hopName, tests }: Props) {
  const [data, setData] = useState<Awaited<ReturnType<typeof landingList>>>()
  const [error, setError] = useState('')
  const [edit, setEdit] = useState<Landing | 'new'>()
  const [reload, setReload] = useState(0)
  useEffect(() => {
    let live = true
    setError('')
    landingList().then(next => { if (live) setData(next) }, e => { if (live) setError(message(e)) })
    return () => { live = false }
  }, [revision, running, reload])
  const pending = data?.running && !data.entries.some(n => n.primary && n.live)
  return <section className="sub-panel isp-panel">
    <div className="sb-row sub-head"><h3>ISP 地址</h3>
      <button className="secondary" onClick={() => setEdit('new')}><Plus size={15}/>添加 ISP 地址</button>
    </div>
    {error && <div role="alert">{error} <button className="link" onClick={() => setReload(n => n+1)}>刷新</button></div>}
    {pending && data?.running && <p className="sb-message">当前内核已载入 {address(data.running)}。点击下方「应用并重启」载入已选地址。</p>}
    <div className="isp-entries">
      {data?.entries.map(n => <div className="isp-entry" key={n.id}>
        <div><b>{n.name || '静态 ISP'}</b><small>{address(n)}{n.expectedIp && ' · 预期出口 ' + n.expectedIp}</small></div>
        <TestLine tests={tests} landing={n.id} id={hop} name={n.name || address(n)}/>
        <button className="link" onClick={() => setEdit(n)}>编辑</button>
        {n.primary ? <span className="sub-enabled"><Check size={14}/>{n.live && !bypass ? '生效中' : pending ? '待生效' : '已选用'}</span> :
          <button className="link" aria-label={'选用 ' + address(n)} disabled={tests.busy}
            onClick={() => save('useLanding', { id:n.id }).catch(e => setError(message(e)))}>{n.live ? '撤销切换' : '选用'}</button>}
      </div>)}
    </div>
    <p>每次只启用一个 SOCKS5 落地。测试使用前置线路「{hopName}」，不会切换当前地址。</p>
    {tests.progress?.error && <p role="alert">{tests.progress.error}</p>}
    {edit && <Editor initial={edit === 'new' ? undefined : edit} save={save} close={() => setEdit(undefined)}/>}
  </section>
}
