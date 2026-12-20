import { useEffect, useRef, useState } from 'react'
import { Check, Plus, RefreshCw } from 'lucide-react'
import { subscriptions, type Subscription } from './singbox'
import './subscriptions.css'

interface Props {
  onSave: (group: Subscription, refresh?: boolean) => Promise<boolean>
  onRefresh: (group?: Subscription) => Promise<boolean>
  revision: number
  createOnOpen: boolean
  created: () => void
}

function emptyGroup(): Subscription {
  return { id: '', name: '', url: '', userAgent: '', filter: '', enabled: true, count: 0 }
}

function message(reason: unknown, fallback: string) {
  if (reason instanceof Error) return reason.message || fallback
  return typeof reason === 'string' && !reason.includes('invoke') ? reason : fallback
}

function host(url: string) {
  try { return new URL(url).hostname } catch { return '' }
}

function SubscriptionEditor({ initial, save, close }: {
  initial: Subscription; save: Props['onSave']; close: () => void
}) {
  const [draft, setDraft] = useState(initial)
  const [busy, setBusy] = useState<'save' | 'update' | null>(null)
  const [error, setError] = useState('')
  const modal = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const dialog = modal.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])

  async function submit(refresh: boolean) {
    if (busy) return
    const group = {
      ...draft, name: draft.name.trim(), url: draft.url.trim(),
      userAgent: draft.userAgent.trim(), filter: draft.filter.trim(),
    }
    if (!group.url.startsWith('https://') || !host(group.url)) {
      setError('请填写完整的 HTTPS 订阅地址。')
      return
    }
    setBusy(refresh ? 'update' : 'save')
    setError('')
    try {
      if (await save(group, refresh)) close()
    } catch (reason) {
      setError(message(reason, '保存失败，请检查订阅设置。'))
    } finally { setBusy(null) }
  }

  return <dialog ref={modal} className="sb-dialog sub-dialog" aria-labelledby="sub-title"
    onCancel={event => { event.preventDefault(); if (!busy) close() }}>
    <h2 id="sub-title">{initial.id ? '编辑订阅分组' : '添加订阅分组'}</h2>
    <form autoComplete="off" onSubmit={event => {
      event.preventDefault()
      const button = (event.nativeEvent as SubmitEvent).submitter
      void submit(button?.getAttribute('value') === 'update')
    }}>
      <fieldset disabled={!!busy}>
        <label>别名（分组名称）
          <input value={draft.name} maxLength={96} placeholder="留空自动命名"
            onChange={e => setDraft({ ...draft, name: e.target.value })}/>
        </label>
        <label>订阅地址（URL）
          <input required type="url" value={draft.url} maxLength={8192} placeholder="https://" spellCheck={false}
            onChange={e => setDraft({ ...draft, url: e.target.value })}/>
          <small>地址可能包含访问凭据，保存在本机明文配置中，请勿外传。</small>
        </label>
        <label>User-Agent（可选）
          <input value={draft.userAgent} maxLength={512} placeholder="留空使用默认值" spellCheck={false}
            onChange={e => setDraft({ ...draft, userAgent: e.target.value })}/>
        </label>
        <label>节点名称过滤（正则表达式，可选）
          <input value={draft.filter} maxLength={1024} placeholder="例如 香港|日本" spellCheck={false}
            onChange={e => setDraft({ ...draft, filter: e.target.value })}/>
          <small>更新时仅保留名称匹配的节点，留空保留全部。</small>
        </label>
        <label className="sub-check"><input type="checkbox" checked={draft.enabled}
          onChange={e => setDraft({ ...draft, enabled: e.target.checked })}/>参与批量更新</label>
        {error && <p role="alert">{error}</p>}
        <div className="sb-row">
          <button type="button" className="link" onClick={close}>取消</button>
          <button type="submit" className="secondary" value="save">{busy === 'save' ? '保存中…' : '保存'}</button>
          <button type="submit" className="primary" value="update">{busy === 'update' ? '更新中…' : '保存并更新'}</button>
        </div>
      </fieldset>
    </form>
  </dialog>
}

export function SubscriptionPanel({ onSave, onRefresh, revision, createOnOpen, created }: Props) {
  const [groups, setGroups] = useState<Subscription[]>([])
  const [edit, setEdit] = useState<Subscription>()
  const [loading, setLoading] = useState(true)
  const [retry, setRetry] = useState(0)
  const [error, setError] = useState('')
  const [updating, setUpdating] = useState<string | null>(null)
  const opened = useRef(false)
  useEffect(() => {
    if (createOnOpen && !opened.current) {
      setEdit(emptyGroup())
      created()
    }
    opened.current = createOnOpen
  }, [createOnOpen, created])

  useEffect(() => {
    let live = true
    setLoading(true)
    setError('')
    const timer = window.setTimeout(async () => {
      try {
        const data = await subscriptions()
        if (live) setGroups(data)
      } catch (reason) {
        if (live) {
          setGroups([])
          setError(message(reason, '无法读取订阅分组，请重试。'))
        }
      } finally { if (live) setLoading(false) }
    }, 0)
    return () => { live = false; window.clearTimeout(timer) }
  }, [revision, retry])

  async function refresh(group?: Subscription) {
    if (updating !== null) return
    setUpdating(group?.id ?? '')
    setError('')
    try {
      await onRefresh(group)
    } catch (reason) {
      setError(message(reason, '订阅更新失败，请检查地址和网络。'))
    } finally { setUpdating(null) }
  }

  const enabled = groups.filter(g => g.enabled).length
  return <div className="sub-panel">
    <fieldset disabled={loading || updating !== null}>
      <div className="sb-row sub-head">
        <h3>订阅分组设置</h3>
        <button className="secondary" disabled={!enabled} onClick={() => refresh()}><RefreshCw size={14}/>
          {updating === '' ? '更新中…' : '更新全部订阅'}</button>
        <button className="primary" onClick={() => setEdit(emptyGroup())}><Plus size={16}/>添加订阅</button>
      </div>
      {error && <div className="sb-row"><p role="alert">{error}</p>
        {!groups.length && <button className="link" onClick={() => setRetry(r => r + 1)}>重试</button>}</div>}
      {groups.length ? <>
        <table aria-label="订阅分组">
          <thead><tr><th>分组名称</th><th>节点数</th><th>批量更新</th><th>操作</th></tr></thead>
          <tbody>{groups.map(group => <tr key={group.id}>
            <td><b>{group.name}</b><small>{host(group.url)}</small></td>
            <td>{group.count}</td>
            <td>{group.enabled ? <span className="sub-enabled"><Check size={14}/>参与</span> : <span>不参与</span>}</td>
            <td><div className="sub-actions">
              <button className="link" aria-label={'编辑 ' + group.name} onClick={() => setEdit(group)}>编辑</button>
              <button className="link" aria-label={'更新 ' + group.name} onClick={() => refresh(group)}>
                {updating === group.id ? '更新中…' : '更新本组'}</button>
            </div></td>
          </tr>)}</tbody>
        </table>
        <p>共 {groups.length} 组，{enabled} 组参与「更新全部订阅」。未参与的分组仍可单独更新。</p>
      </> : !error && <p className="sb-none" role="status">{loading ? '正在读取订阅分组…' : '暂无订阅。点击「添加订阅」，粘贴机场订阅地址后选择「保存并更新」。'}</p>}
    </fieldset>
    {edit && <SubscriptionEditor initial={edit} save={onSave} close={() => setEdit(undefined)}/>}
  </div>
}
