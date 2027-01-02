export const channels = {
  proxy:{name:'Proxy',color:'#376fec'}, isp:{name:'ISP',color:'#8854ce'},
  direct:{name:'直连',color:'#0ba581'}, oc:{name:'OC',color:'#c3832f'},
  unknown:{name:'未知出口',color:'#7989a1'}, unattributed:{name:'未归属',color:'#a5afbe'},
}
export type Channel = keyof typeof channels
export type Mode = 'app' | 'host'
export type Metric = 'total' | 'up' | 'down'
export type UsageRow = { app:string; host:string; channel:Channel; up:number; down:number; total:number }
export type Report = {
  days:number; rows:UsageRow[]; total:number; from:string|null; to:string|null
  collector:{ status:'starting'|'running'|'busy'|'error'|'stopped'; sampledAt?:number; warning?:string; apiReady:boolean }
}
export type Rank = {
  id:string; name:string; up:number; down:number; total:number
  breakdown:Partial<Record<Channel,number>>; rows:UsageRow[]
}
export const lanes=Object.keys(channels) as Channel[]
export function byteSize(bytes:number) {
  if (!bytes) return '0 B'
  const scale=Math.min(4,Math.floor(Math.log(bytes)/Math.log(1024)))
  return (bytes / 1024**scale).toFixed(scale?1:0)+' '+['B','KiB','MiB','GiB','TiB'][scale]
}
export function channelTotals(rows:UsageRow[]) {
  const totals:Record<Channel,number>={proxy:0,isp:0,direct:0,oc:0,unknown:0,unattributed:0}
  for(const row of rows) totals[row.channel]+=row.total
  return totals
}
export function ranking(rows:UsageRow[],mode:Mode,channel:Channel|'all',by:Metric,query='') {
  const groups=new Map<string,Rank>()
  const term=query.trim().toLowerCase()
  for(const row of rows) {
    if(channel!=='all' && channel!==row.channel)continue
    const missing=row.channel==='unattributed'
    const name=missing?'未归属流量':row[mode] || (mode==='app'?'未识别应用':'未识别目标')
    if(term && !name.toLowerCase().includes(term) && !row.app.toLowerCase().includes(term) && !row.host.toLowerCase().includes(term))continue
    const id=missing?'?':'='+row[mode]
    let item=groups.get(id)
    if(!item){
      item={id,name,up:0,down:0,total:0,breakdown:{},rows:[]}
      groups.set(id,item)
    }
    item.up+=row.up
    item.down+=row.down
    item.total+=row.total
    item.breakdown[row.channel]=(item.breakdown[row.channel]??0)+row.total
    item.rows.push(row)
  }
  return [...groups.values()].sort((a,b)=>b[by]-a[by] || b.total-a.total || a.name.localeCompare(b.name))
}
