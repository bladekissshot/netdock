import { useState,useEffect,useMemo } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, CircleHelp, Search, Trash2, X } from 'lucide-react'
import { clock } from './model'
import { byteSize, channelTotals, channels, lanes, ranking, type Channel, type Metric, type Mode, type Rank, type Report } from './usage'
import './usage.css'

const metricNames={down:'下载',up:'上传',total:'合计'} as const
function Breakdown({item}:{item:Rank}) {
  return <div className="usage-breakdown">
    {lanes.map(k=>item.breakdown[k] ? <span key={k}><i style={{background:channels[k].color}}/>{channels[k].name} <b>{byteSize(item.breakdown[k])}</b></span>:null)}
  </div>
}
function Line({item,mode,selected,onSelect,by,max,n,detail=false}:{
  item:Rank; mode:Mode; selected:boolean; onSelect:()=>void; by:Metric; max:number; n:number; detail?:boolean
}) {
  const [limit,setLimit]=useState(8)
  const expandable=!detail && item.id!=='?'
  const flip=mode==='app'?'host':'app'
  const children=useMemo(()=>selected && expandable ? ranking(item.rows,flip,'all',by):[],[selected,expandable,item,flip,by])
  const content=<>
    <span className="usage-name" title={item.name}>
      {expandable ? (selected?<ChevronDown/>:<ChevronRight/>) : <span/>}
      <span className="usage-number">{n}</span><b>{item.name}</b>
    </span>
    <span className="usage-meter" title={lanes.filter(k=>item.breakdown[k]).map(k=>channels[k].name+' '+byteSize(item.breakdown[k]!)).join(' · ')}>
      {lanes.map(k=>item.breakdown[k] ? <i key={k} style={{background:channels[k].color,width:100*item.breakdown[k]!/Math.max(max,1)+'%'}}/>:null)}
    </span>
    <span>{byteSize(item.down)}</span><span>{byteSize(item.up)}</span><b>{byteSize(item.total)}</b>
  </>
  if (!expandable) return <div className="usage-grid usage-line" title={item.id==='?'?'内核已计量但没有采到连接明细':item.name}>{content}</div>
  return <div className="usage-entry">
    <button className="usage-grid usage-line" aria-expanded={selected} onClick={()=>{onSelect();setLimit(8)}}>{content}</button>
    {selected && <div className="usage-drill">
      <Breakdown item={item}/>
      <small>{mode==='app'?'访问目标':'来源应用'} · {children.length} 项</small>
      {children.slice(0,limit).map((child,i)=><Line item={child} key={child.id} mode={flip} detail
        selected={false} onSelect={()=>{}} max={item.total} by={by} n={i+1}/>)}
      {children.length>limit && <button className="link" onClick={()=>setLimit(n=>n+30)}>显示更多</button>}
    </div>}
  </div>
}

export function UsagePanel() {
  const [days,setDays]=useState(1)
  const [mode,setMode]=useState<Mode>('app')
  const [channel,setChannel]=useState<Channel|'all'>('all')
  const [sort,setSort]=useState<Metric>('total')
  const [open,setOpen]=useState('')
  const [limit,setLimit]=useState(5)
  const [search,setSearch]=useState('')
  const [report,setReport]=useState<Report>()
  const [error,setError]=useState('')
  const [confirm,setConfirm]=useState(false)
  const [clearing,setClearing]=useState(false)
  const [help,setHelp]=useState(false)
  useEffect(()=>{
    if(clearing)return
    let disposed=false, pending=false
    async function load(){
      if(pending || document.hidden)return
      pending=true
      try {
        const data=await invoke<Report>('traffic_stats',{days})
        if(!disposed){setReport(data);setError('')}
      }catch{if(!disposed)setError('无法读取本机统计，正在重试')}
      finally{pending=false}
    }
    void load()
    const timer=window.setInterval(load,5000)
    document.addEventListener('visibilitychange',load)
    return ()=>{disposed=true;clearInterval(timer);document.removeEventListener('visibilitychange',load)}
  },[days,clearing])
  function reset(){setOpen('');setLimit(5)}
  async function clear(){
    setClearing(true)
    try {
      await invoke('clear_traffic')
      setReport(undefined);setSearch('');setChannel('all');reset();setConfirm(false)
    }catch{setError('未能清空统计，请稍后重试')}
    finally{setClearing(false)}
  }
  const current=report?.days===days ? report : undefined
  const totals=useMemo(()=>channelTotals(current?.rows??[]),[current])
  const rows=useMemo(()=>ranking(current?.rows??[],mode,channel,sort,search),[current,mode,channel,sort,search])
  const max=rows.reduce((n,row)=>Math.max(n,row.total),0)
  const collector=current?.collector
  const note=error || collector?.warning || (collector?.status==='running' ?
    '更新于 '+clock(collector.sampledAt!) : collector?.status==='stopped'?'托管代理未运行': '等待采样')
  return <section className="panel usage" aria-label="流量统计">
    <div className="panel-head">
      <h2>流量统计</h2>
      <button className="icon" aria-label="统计口径" aria-expanded={help} onClick={()=>setHelp(!help)}><CircleHelp size={15}/></button>
      <small className="usage-status">{note}</small>
      <div className="usage-segment">{[1,7,30].map(n=><button key={n} aria-pressed={days===n}
        onClick={()=>{setDays(n);reset()}}>{n===1?'今天':'近 '+n+' 天'}</button>)}</div>
    </div>
    {help && <p className="usage-help">仅统计托管 sing-box 的收发字节，按本机自然日保存 30 天。每秒采样，短连接未能分配的字节列为未归属。网址仅记录主机名或目标 IP。ISP 仅计一次，熔断转出的流量计入 Proxy。与网卡速率、供应商账单可能不同。{collector && !collector.apiReady && '本机只读接口未启动。'}</p>}
    <div className="usage-lanes">
      {(['all',...lanes] as const).map(k=>{
        const amount=k==='all'?current?.total:totals[k]
        if((k==='unknown'||k==='unattributed') && !amount && channel!==k)return null
        return <button key={k} aria-pressed={channel===k} onClick={()=>{setChannel(k);reset()}}>
          {k!=='all'&&<i style={{background:channels[k].color}}/>}{k==='all'?'全部':channels[k].name}
          <b>{current?byteSize(amount??0):'—'}</b>
        </button>
      })}
    </div>
    <div className="usage-controls">
      <div className="usage-segment">{(['app','host'] as const).map(k=>
        <button key={k} aria-pressed={mode===k} onClick={()=>{setMode(k);reset()}}>{k==='app'?'按应用':'按网址'}</button>)}</div>
      <label><Search size={14}/><input value={search} onChange={e=>{setSearch(e.target.value);reset()}} aria-label="筛选流量统计" placeholder="应用、域名或 IP" autoComplete="off" spellCheck={false}/>
        {search&&<button aria-label="清空统计搜索" onClick={()=>{setSearch('');reset()}}><X size={14}/></button>}</label>
    </div>
    <div className="usage-grid usage-heading">
      <span>{mode==='app'?'应用':'访问目标'} · {rows.length}</span><span>渠道分布</span>
      {(['down','up','total'] as const).map(m=><button key={m} aria-pressed={sort===m} onClick={()=>setSort(m)}>
        {sort===m?<ArrowDown size={13}/>:m==='up'?<ArrowUp size={12}/>:null}{metricNames[m]}</button>)}
    </div>
    {rows.slice(0,limit).map((item,i)=><Line key={item.id} n={i+1} item={item} mode={mode} by={sort} max={max} selected={open===item.id}
      onSelect={()=>setOpen(prev=>prev===item.id?'':item.id)}/>)}
    {!rows.length && <div className="usage-empty">{error || (!current?'正在读取流量统计…':current.total?'没有符合条件的流量':'暂无记录。启动托管代理后，统计会在后台自动累积。')}</div>}
    <div className="usage-footer">
      {rows.length>limit?<button className="link" onClick={()=>setLimit(n=>n+20)}>显示更多 · 还剩 {rows.length-limit} 项</button>:
        limit>5?<button className="link" onClick={reset}>收起排行</button>:<small>本机保存 30 天 · 点击条目查看明细</small>}
      {confirm ? <div>清空所有日期的统计？
        <button disabled={clearing} className="link" onClick={()=>void clear()}>确认清空</button>
        <button className="link" onClick={()=>setConfirm(false)}>取消</button></div> :
        <button className="usage-clear" onClick={()=>setConfirm(true)}><Trash2 size={13}/>清空统计</button>}
    </div>
  </section>
}
