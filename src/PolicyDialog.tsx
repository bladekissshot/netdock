import { useEffect, useRef, useState } from 'react'
import { chooseExe } from './singbox'
import { exitNames, type PolicyRule, type PolicyTarget } from './routing'
import { macOS } from './platform'

const inputs = { normal:'常规代理', fixed:'ISP 专用', 'app-tun':'应用 TUN', wininet:'系统代理' }

export function PolicyDialog({ initial, target, submit, close }: {
  initial?: PolicyRule; target?:PolicyTarget; submit:(r:PolicyRule)=>void; close:()=>void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [exit,setExit]=useState(initial?.target ?? target ?? 'normal')
  const [error,setError]=useState('')
  const [paths,setPaths]=useState(initial?.process.join('\n') ?? '')
  const pass = exit==='rules'
  useEffect(()=>{const el=dialog.current!;el.showModal();return ()=>el.close()},[])
  function save(form: FormData) {
    const text=(id:string)=>String(form.get(id)??'').trim()
    const lines=(id:string)=>text(id).split(/\r?\n/).map(x=>x.trim()).filter(Boolean)
    const hosts=(id:string)=>lines(id).map(s=>s.replace(/^\.|\.$/g,'').toLowerCase())
    const ports=text('ports').split(/[\s,，]+/).filter(Boolean).map(Number)
    if (ports.some(p=>!Number.isInteger(p)||p<1||p>65535)) return setError('端口应为 1 至 65535 的整数')
    const rule:PolicyRule = {
      enabled:initial?.enabled??true,name:text('name'),target:exit,process:lines('process'),processRegex:lines('processRegex'),
      ispProcessRegex:exit==='linked'?lines('ispProcessRegex'):[],
      suffix:hosts('suffix'),domain:hosts('domain'),regex:lines('regex'),cidr:lines('cidr'),
      inbound:form.getAll('inbound').map(String),network:text('network') as PolicyRule['network'],ports,
      stage:(text('stage')||'early') as PolicyRule['stage'],dns:(text('dns')||'inherit') as PolicyRule['dns'],
      privateDirect:form.has('privateDirect'),sharedDns:form.has('sharedDns'),strict:exit==='isp'&&form.has('strict'),
      sniff:form.has('sniff'),sniffRanges:lines('sniffRanges'),rejectQuic:form.has('rejectQuic'),directMode:exit==='direct'&&form.has('directMode'),
    }
    if(!rule.name) return setError('请填写规则名称')
    if(![rule.process,rule.processRegex,rule.suffix,rule.domain,rule.regex,rule.cidr,rule.inbound].some(v=>v.length))
      return setError('请指定应用、目标或入口，避免匹配所有连接')
    if(rule.sniff&&!rule.process.length&&!rule.processRegex.length) return setError('识别主机名需要指定应用')
    submit(rule)
  }
  async function pick(){
    try {
      const path=await chooseExe()
      if(path)setPaths(s=>[s,path].filter(Boolean).join('\n'))
    } catch {setError('无法选择应用，请手动填写进程名或路径。')}
  }
  function field(id:'domain'|'suffix'|'cidr'|'regex'|'processRegex'|'ispProcessRegex'|'sniffRanges',label:string){
    return <label>{label}<textarea name={id} rows={2} spellCheck={false} defaultValue={initial?.[id].join('\n')}/></label>
  }
  function flag(id:'strict'|'privateDirect'|'sharedDns'|'sniff'|'rejectQuic'|'directMode',label:string){
    return <label className="pr-check"><input type="checkbox" name={id} defaultChecked={initial?.[id]}/>{label}</label>
  }
  return <dialog ref={dialog} className="sb-dialog sb-rule-form pr-dialog" onCancel={close} aria-label="组合规则">
    <h2>{initial?'编辑':'添加'}组合规则</h2>
    <form onSubmit={e=>{e.preventDefault();save(new FormData(e.currentTarget))}}>
      <div className="sb-rule-pair">
        <label>名称<input required autoFocus name="name" defaultValue={initial?.name} maxLength={80}/></label>
        <label>出口<select aria-label="出口" value={exit} onChange={e=>setExit(e.target.value as PolicyTarget)}>
          {Object.entries(exitNames).map(([id,name])=><option value={id} key={id}>{name}</option>)}
        </select></label>
      </div>
      {exit==='oc'&&<p>仅通过 VPN 覆盖的办公网段访问。没有匹配的隧道路由时阻止连接。</p>}
      {exit==='linked'&&<p>跟随方案的联动出口，在 Proxy 和 ISP 之间切换。</p>}
      {pass&&<p>让此进程进入 TUN 白名单，继续按目标规则分流。</p>}
      <div className="sb-row"><b>匹配条件</b><small>每行一项，同类任选，应用与目标同时匹配</small>
        <button type="button" className="link" onClick={pick}>选择应用</button>
      </div>
      <label>进程名或完整路径<textarea rows={2} name="process" value={paths} onChange={e=>setPaths(e.target.value)} spellCheck={false}
        placeholder={macOS?'进程名、.app 或绝对路径':'程序名.exe 或绝对路径'}/></label>
      {!pass&&<div className="sb-rule-pair">{field('suffix','域名及其子域名')}{field('domain','完整域名')}</div>}
      <details open={!!initial && !!(initial.processRegex.length || initial.cidr.length || initial.regex.length || initial.inbound.length || initial.ports.length || initial.network)}>
        <summary>进程正则、网段及协议</summary>
        {field('processRegex','进程路径正则')}
        {exit==='linked'&&field('ispProcessRegex','联动到 ISP 时追加的进程正则')}
        {!pass&&<>
          <div className="sb-rule-pair">{field('regex','域名正则')}{field('cidr','目标 IP / CIDR')}</div>
          <div className="sb-rule-pair">
            <label>协议<select name="network" defaultValue={initial?.network}><option value="">不限</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
            <label>端口<input name="ports" placeholder="多个端口用逗号分隔" defaultValue={initial?.ports.join(', ')}/></label>
          </div>
          {field('sniffRanges','附加识别端口范围（起始:结束，每行一组）')}
          <div className="pr-options">{Object.entries(inputs).map(([value,label])=><label key={value} className="pr-check">
            <input type="checkbox" name="inbound" value={value} defaultChecked={initial?.inbound.includes(value)}/>{label}
          </label>)}</div>
        </>}
      </details>
      {!pass&&<>
        <div className="sb-rule-pair">
          <label>匹配时机<select name="stage" defaultValue={initial?.stage ?? 'both'}>
            <option value="early">白名单前</option><option value="after">识别域名后</option><option value="both">前后均匹配</option>
          </select></label>
          <label>DNS<select name="dns" defaultValue={initial?.dns}>
            <option value="inherit">沿用方案</option><option value="exit">跟随出口</option><option value="local">系统解析</option>
          </select></label>
        </div>
        <div className="pr-options">
          {exit==='isp'&&flag('strict','熔断时禁止回退')}
          {exit==='direct'&&flag('directMode','仅直连模式')}
          {exit!=='oc'&&flag('privateDirect','私网直连')}{flag('rejectQuic','拒绝 UDP 443')}{flag('sniff','识别进程的 HTTP / TLS 主机名')}
          {flag('sharedDns','DNS 匹配不限制入口')}
        </div>
      </>}
      {error&&<p role="alert">{error}</p>}
      <div className="sb-row"><button type="button" className="secondary" onClick={close}>取消</button>
        <button type="submit" className="primary">确认修改</button></div>
    </form>
  </dialog>
}
