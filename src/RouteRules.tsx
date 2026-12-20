import { useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import type { DomainRule, Target } from './singbox'

const labels: Record<DomainRule['kind'], string> = {
  suffix: '域名及子域名', full: '完整域名', keyword: '域名关键词', ip: 'IP / CIDR', regex: '域名正则',
}
const examples = {
  suffix: 'example.com\nhttps://example.org/docs', full: 'api.example.com', keyword: 'example',
  ip: '192.0.2.1\n203.0.113.0/24', regex: '^api[0-9]+\\.example\\.com$',
}
const actions: Record<Target, string> = { normal: 'Proxy · 机场', isp: 'ISP · 固定出口', direct: 'Direct · 直连', block: 'Block · 阻止' }

function parse(raw: string, kind: DomainRule['kind']): Pick<DomainRule,'suffix'|'kind'> {
  let suffix = raw.trim()
  if (/^https?:\/\//i.test(suffix)) {
    const url = new URL(suffix)
    if (url.username || url.password) throw new Error('请移除网址中的用户名和密码')
    suffix = url.hostname.replace(/^\[|\]$/g, '')
    if (kind === 'regex') kind = 'full'
  }
  if (kind === 'suffix' || kind === 'full') {
    suffix = suffix.replace(/^\*?\./, '').replace(/\.$/, '').toLowerCase()
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(suffix) || suffix.includes(':')) kind = 'ip'
    else {
      if (/[/?#@\s\\*]/.test(suffix)) throw new Error('请填域名或以 http://、https:// 开头的网址')
      suffix = new URL('https://' + suffix).hostname
    }
  }
  if (!suffix) throw new Error('请输入匹配内容')
  if (kind === 'ip' && !/^[\da-f.:]+(\/\d+)?$/i.test(suffix)) throw new Error('请填写 IP 或 CIDR 网段')
  return { suffix, kind }
}

function RuleDialog({ initial, accept, close }: {
  initial?: DomainRule; accept: (rules: DomainRule[]) => void; close: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const [kind, setKind] = useState<DomainRule['kind']>(initial?.kind ?? 'suffix')
  const [target, setTarget] = useState<Target>(initial?.target ?? 'normal')
  const [text, setText] = useState(initial?.suffix ?? '')
  const [error, setError] = useState('')
  useEffect(() => { const el = ref.current!; el.showModal(); return () => el.close() }, [])
  return <dialog ref={ref} className="sb-dialog sb-rule-form" aria-labelledby="sb-rule-heading" onCancel={close}>
    <h2 id="sb-rule-heading">{initial ? '编辑路由规则' : '添加路由规则'}</h2>
    <form onSubmit={event => {
      event.preventDefault()
      try {
        const rules = text.split(/\r?\n/).filter(s => s.trim()).map(line =>
          ({ ...parse(line, kind), target, enabled: initial?.enabled ?? true }))
        if (!rules.length) throw new Error('请填写匹配内容')
        if (initial && rules.length !== 1) throw new Error('编辑时一次只能修改一条规则')
        accept(rules)
      } catch (e) { setError(e instanceof TypeError ? '网址格式不正确' : (e as Error).message) }
    }}>
      <div className="sb-rule-pair">
        <label>匹配方式<select value={kind} onChange={e => setKind(e.target.value as DomainRule['kind'])}>
          {Object.entries(labels).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select></label>
        <label>出站 (outboundTag)<select value={target} onChange={e => setTarget(e.target.value as Target)}>
          {Object.entries(actions).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select></label>
      </div>
      <label>匹配内容{!initial && '（每行一条）'}
        <textarea autoFocus spellCheck={false} value={text} rows={initial ? 2 : 5}
          placeholder={examples[kind]} onChange={e => setText(e.target.value)}/>
      </label>
      <p>{kind === 'ip' ? '按已知的目标 IP 匹配，不主动解析域名。' : kind === 'regex' ? '正则表达式匹配域名。保存方案时由内核校验。'
        : '可粘贴完整网址。只匹配主机名，不保存路径、参数或片段。'}</p>
      {error && <p role="alert">{error}</p>}
      <div className="sb-row"><button className="secondary" type="button" onClick={close}>取消</button>
        <button className="primary" type="submit">{initial ? '确认修改' : '添加到列表顶部'}</button></div>
    </form>
  </dialog>
}

export function RouteRules({ rules, change }: {rules: DomainRule[]; change: (rules: DomainRule[]) => void}) {
  const [edit, setEdit] = useState<number>()
  function move(from: number, to: number) {
    const next = rules.slice()
    next.splice(to, 0, ...next.splice(from, 1))
    change(next)
  }
  function accept(batch: DomainRule[]) {
    const next = rules.slice()
    next.splice(edit === -1 ? 0 : edit!, edit === -1 ? 0 : 1, ...batch)
    const keys = next.filter(r => r.enabled).map(r => r.kind + '\n' + r.suffix)
    if (new Set(keys).size !== keys.length) throw new Error('已有相同条件，请直接编辑原规则')
    change(next)
    setEdit(undefined)
  }
  return <div className="sb-custom">
    <div className="sb-row">
      <h3>自定义路由规则 · {rules.length}</h3>
      <button className="primary" onClick={() => setEdit(-1)}><Plus size={15}/>添加规则</button>
    </div>
    <p>从上到下首次命中即生效。常规入口先处理内置直连例外，再匹配下方规则、进程和导入规则。</p>
    {!rules.length ? <div className="sb-empty">添加网址或域名，指定走 Proxy、ISP、Direct 或 Block。</div> :
      <div className="sb-rule-scroll"><table className="sb-grid">
        <thead><tr><th>启用</th><th>匹配条件</th><th>出站</th><th>操作</th></tr></thead>
        <tbody>{rules.map((r, i) => <tr key={i} className={r.enabled ? '' : 'sb-disabled'}>
          <td><input type="checkbox" aria-label={'启用第 ' + (i + 1) + ' 条规则'} checked={r.enabled}
            onChange={() => change(rules.map((item,j) => i === j ? { ...item, enabled: !item.enabled } : item))}/></td>
          <td><button className="sb-match" title="编辑规则" onClick={() => setEdit(i)}>{r.suffix}</button><small>{labels[r.kind]}</small></td>
          <td><span className={'sb-dest sb-' + r.target}>{actions[r.target]}</span></td>
          <td><div className="sb-row">
            <button className="link" onClick={() => setEdit(i)}>编辑</button>
            <button className="icon" title="上移" disabled={!i} onClick={() => move(i,i-1)}><ArrowUp size={14}/></button>
            <button className="icon" title="下移" disabled={i === rules.length-1} onClick={() => move(i,i+1)}><ArrowDown size={14}/></button>
            <button className="icon" title="删除" onClick={() => change(rules.filter((_,j) => j !== i))}><Trash2 size={14}/></button>
          </div></td>
        </tr>)}</tbody>
      </table></div>}
    {edit !== undefined && <RuleDialog initial={rules[edit]} accept={accept} close={() => setEdit(undefined)}/>}
  </div>
}
