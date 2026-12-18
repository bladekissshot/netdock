import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Check, ChevronRight, Link2, LockKeyhole, ShieldCheck } from 'lucide-react'
import { isManaged, linked, managed, products, type AppId, type Managed, type Running } from './model'
import { ready, type ManagedState, type Operation, type Preset } from './managed'
import { Mark, Status } from './Topology'
import './applications.css'

const apps = {
  proxy: { purpose: '代理方案', file: 'v2rayN.exe', presets: { primary: '日常代理', secondary: '备用代理' } },
  vpn: { purpose: '连接配置', file: 'openconnect-gui.exe', presets: { primary: '办公连接', secondary: '备用连接' } },
  rules: { purpose: '分流配置', file: 'Proxifier.exe', presets: { primary: '日常规则', secondary: '开发规则' } },
  codex: { purpose: 'Codex CLI', description: '原生配置选择与状态查询' },
  claude: { purpose: '开发助手', description: '原生配置选择与状态查询' },
  anti: { purpose: '开发环境', description: '应用状态与账号选择' },
  game: { purpose: '游戏加速', description: '加速状态与启停' },
}
const repositories: Partial<Record<AppId, string>> = {
  proxy: '2dust/v2rayN', codex: 'openai/codex', claude: 'anthropics/claude-code',
}

function PublishedVersion({ repo }: { repo: string }) {
  const [result, setResult] = useState('')
  const [loading, setLoading] = useState(false)
  async function check() {
    setLoading(true)
    try {
      const response = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
        credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: AbortSignal.timeout(8000),
      })
      if (!response.ok) throw new Error()
      const { tag_name: tag } = await response.json()
      if (typeof tag !== 'string' || !/^[\w.+-]{1,64}$/.test(tag)) throw new Error()
      setResult(`公开发行版：${tag}`)
    } catch {
      setResult('查询失败，请稍后重试')
    } finally {
      setLoading(false)
    }
  }
  return <div className="section-block">
    <div className="row"><b>公开发行版</b><button className="secondary" disabled={loading} onClick={check}>{loading ? '查询中…' : '查询最新版本'}</button></div>
    <p>仅在点击时请求 GitHub Releases API（{repo}），不发送本机版本或配置。结果不是已安装版本。</p>
    {result && <strong role="status">{result}</strong>}
  </div>
}

type Binding = { version?: string | null; error?: string }
function Installation({ id, record }: { id: Managed; record: (message: string) => void }) {
  const [binding, setBinding] = useState<Binding>({})
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const { name } = products[id]
  useEffect(() => {
    let active = true
    invoke<string | null>('application_binding', { id, action: 'version' })
      .then(version => { if (active) setBinding({ version }) })
      .catch(reason => { if (active) setBinding({ error: String(reason) }) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [id])
  async function update(action: 'bind' | 'unbind' | 'version') {
    setBusy(true)
    setError('')
    try {
      const version = await invoke<string | null>('application_binding', { id, action })
      if (!version && action === 'bind') return
      setBinding({ version })
      if (action !== 'version') record(`${name} · ${version ? '已绑定本机安装' : '已解除安装绑定'}`)
    } catch (reason) {
      if (action === 'version') setBinding({ error: String(reason) })
      else setError(String(reason))
    } finally {
      setBusy(false)
    }
  }
  return <>
    <div className="section-block">
      <div className="row">本机版本<b>{busy ? '处理中…' : binding.version ?? (binding.error ? '无法确认' : '未绑定')}</b></div>
      <p>选择 {apps[id].file}，仅在本机记录安装位置并核对文件版本。解除绑定不会卸载应用。</p>
      <div className="app-buttons">
        <button className="primary" disabled={busy} onClick={() => update('bind')}>{binding.version ? '重新绑定' : '选择已安装应用'}</button>
        {(binding.version || binding.error) && <>
          <button className="secondary" disabled={busy} onClick={() => update('version')}>重新核对</button>
          <button className="link" disabled={busy} onClick={() => update('unbind')}>解除绑定</button>
        </>}
      </div>
      {(error || binding.error) && <p role="alert">{error || binding.error}</p>}
    </div>
    <div className="section-block"><h3><LockKeyhole size={16}/>配置写入未开放</h3>
      <p>当前只识别安装和版本。尚未验证该客户端的独占编辑、反向同步和生效回读能力，不能把绑定视为已接管配置。</p>
    </div>
  </>
}

function ConfigEditor({ id, state, send }: { id: Managed; state: ManagedState; send: (event: Operation) => void }) {
  const { presets, purpose } = apps[id]
  const { committed, session } = state
  const native = session?.source === 'native'
  return <div className="section-block">
    <div className="row"><b>{purpose}</b><span>已提交 · r{committed.revision} · {presets[committed.preset]}</span></div>
    {session ? <div className="editor">
      <h3>{native ? '原生界面 · 隔离草稿' : 'NetDock · 独占编辑'}</h3>
      <p>此时不能启停该应用或切换依赖它的场景。{native ? '原生保存后自动回读到 NetDock。' : '草稿仅在验证通过后生效。'}</p>
      <div className="segmented">{(['primary', 'secondary'] as Preset[]).map(preset =>
        <button key={preset} aria-pressed={session.draft === preset} onClick={() => send({ type: 'edit', draft: preset })}>{presets[preset]}</button>)}</div>
      <div className="app-buttons">
        <button className="primary" onClick={() => send({ type: 'commit' })}>{native ? '模拟原生保存' : '保存并验证'}</button>
        <button className="secondary" onClick={() => send({ type: 'cancel' })}>放弃草稿</button>
        <button className="link" onClick={() => send({ type: 'mismatch' })}>模拟回读不符</button>
      </div>
    </div> : state.blocked ? <div className="editor">
      <h3 role="alert">回读不一致 · 已冻结</h3>
      <p>未发布新版本，相关操作已暂停。恢复最近一次提交并通过校验后才能继续。</p>
      <button className="secondary" onClick={() => send({ type: 'restore' })}>模拟恢复并复核</button>
    </div> : <>
      <p>模拟客户端已确认 r{committed.revision}。两种编辑入口共用同一份配置，只有一方可以编辑。</p>
      <div className="app-buttons"><button className="primary" onClick={() => send({ type: 'begin', source: 'netdock' })}>独立配置</button>
        <button className="secondary" onClick={() => send({ type: 'begin', source: 'native' })}>模拟原生编辑</button></div>
    </>}
  </div>
}

interface Props {
  demo: boolean
  configs: Record<Managed, ManagedState>
  change: (id: Managed, event: Operation) => void
  running: Running
  open: (id: Managed) => void
  profiles: () => void
  record: (message: string) => void
}
export function ApplicationCenter({ demo, configs, change, running, open, profiles, record }: Props) {
  const [selected, select] = useState<AppId>('proxy')
  const repo = repositories[selected]
  function card(id: AppId) {
    const config = isManaged(id) ? configs[id] : null
    const detail = config && demo ? config.blocked ? '已冻结' : config.session ? '编辑中' : `r${config.committed.revision}` : ''
    return <button className="row" key={id} aria-pressed={id === selected} onClick={() => select(id)}>
      <Mark id={id}/><div className="grow"><b>{products[id].name}</b><small>{apps[id].purpose}</small></div>
      <small>{detail}</small>{selected === id ? <Check size={16} className="blue"/> : <ChevronRight className="end"/>}
    </button>
  }
  return <div className="app-center">
    <section className="panel catalog">
      <h3><ShieldCheck/>托管 · {managed.length}</h3>{managed.map(card)}
      <h3><Link2/>关联 · {linked.length}</h3>{linked.map(card)}
    </section>
    <section className="panel product" key={selected}>
      <div className="panel-head"><Mark id={selected}/><h2 className="grow">{products[selected].name}</h2>
        <span className="mode">{isManaged(selected) ? '托管' : '关联 · 仅 API'}</span></div>
      {isManaged(selected) ? demo ? <>
        <div className="row">模拟服务<Status active={running[selected]} name={products[selected].status}/></div>
        <ConfigEditor id={selected} state={configs[selected]} send={event => change(selected, event)}/>
        <button className="link" disabled={!ready(configs[selected])} onClick={() => open(selected)}>服务详情与启停<ChevronRight size={15}/></button>
      </> : <Installation id={selected} record={record}/> : <>
        <div className="section-block"><h3>由原应用管理</h3><p>只允许调用公开 API。NetDock 不读取本地配置、不管理安装、不接管进程。</p></div>
        <div className="section-block"><h3>{apps[selected].description}</h3><p>尚未接入经验证的控制 API，实际操作不可用。</p>
          {demo && (selected === 'claude' || selected === 'codex') && <button className="link" onClick={profiles}>预览 API 配置切换 <ChevronRight size={15}/></button>}
        </div>
      </>}
      {!demo && repo && <PublishedVersion repo={repo}/>}
      {demo && <p className="demo-hint">演示模式 · 不连接真实客户端，切换模式将丢弃本次演示设置。</p>}
    </section>
  </div>
}
