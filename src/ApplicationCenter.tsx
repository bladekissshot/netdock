import { macOS } from './platform'
import { useState } from 'react'
import { SingBox } from './SingBoxPanel'
import type { RuleFocus } from './topology'
import { CodexPanel } from './CodexPanel'
import { Check, ChevronRight, FileLock2, Link2, ShieldCheck } from 'lucide-react'
import { MigrationPanel } from './MigrationPanel'
import { linked, managed, products, type AppId } from './model'
import { Mark } from './Mark'
import { OpenConnect } from './OpenConnect'
import type { Phase, Reachability } from './readiness'
import './applications.css'

const repositories: Partial<Record<AppId, string>> = {
  codex: 'openai/codex', claude: 'anthropics/claude-code',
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

export function ApplicationCenter({ record, session, logs, phase, reachability, openSingBox, ruleFocus }: { phase: Phase; reachability: Reachability; record: (message: string) => void; session: string | null; logs: () => void; openSingBox?: boolean; ruleFocus?: RuleFocus }) {
  const [selected, select] = useState<AppId | 'migration'>(openSingBox ? 'singbox' : 'vpn')
  const repo = selected === 'migration' ? undefined : repositories[selected]
  const services: readonly AppId[] = macOS ? managed.filter(id => id !== 'codex') : managed
  const references: readonly AppId[] = macOS ? ['codex', ...linked] : linked
  const codexManaged = selected === 'codex' && !macOS
  function card(id: AppId) {
    return <button className="row" key={id} aria-pressed={id === selected} onClick={() => select(id)}>
      <Mark id={id}/><div className="grow"><b>{products[id].name}</b><small>{macOS && id === 'codex' ? 'CLI 发行版' : products[id].purpose}</small></div>
      {selected === id ? <Check size={16} className="blue"/> : <ChevronRight className="end"/>}
    </button>
  }
  return <div className={selected === 'singbox' ? 'app-center box-center' : 'app-center'}>
    <section className="panel catalog">
      <h3><ShieldCheck/>托管 · {services.length}</h3>{services.map(card)}
      <h3><Link2/>关联 · {references.length}</h3>{references.map(card)}
      <div className="transfer-link">
        <button className="row" aria-pressed={selected === 'migration'} onClick={() => select('migration')}>
          <span className="mark proxy"><FileLock2 size={18}/></span>
          <div className="grow"><b>配置迁移</b><small>{macOS ? '加密导入' : '加密导出与导入'}</small></div>
          {selected === 'migration' ? <Check size={16} className="blue"/> : <ChevronRight className="end"/>}
        </button>
      </div>
    </section>
    <section className="panel product" key={selected}>
      {selected !== 'migration' && selected !== 'singbox' && <div className="panel-head"><Mark id={selected}/><h2 className="grow">{products[selected].name}</h2>
        <span className="mode">{services.includes(selected) ? '托管' : '关联 · 仅 API'}</span></div>}
      {selected === 'migration' ? <MigrationPanel/> : selected === 'vpn' ? <OpenConnect record={record} session={session} logs={logs} phase={phase} reachability={reachability}/> : selected === 'singbox' ? <SingBox record={record} ruleFocus={ruleFocus}/> :
        codexManaged ? <CodexPanel record={record} openProxy={() => select('singbox')}/> :
        <div className="section-block"><h3>由原应用管理</h3><p>仅通过公开 API 关联。当前没有客户端控制接口，请在原应用中操作。</p></div>}
      {repo && <PublishedVersion repo={repo}/>}
    </section>
  </div>
}
