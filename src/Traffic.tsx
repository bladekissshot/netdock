import { useState } from 'react'
import { ArrowDown, ArrowUp, ChevronDown, Radio } from 'lucide-react'
import { clock } from './model'
import { rate, type Nic, type Snapshot } from './network'

const directions = ['rxBps', 'txBps'] as const
const span = 60_000
const width = 600
const height = 120

type Point = { x: number; y: number }
function curves(points: (Point | null)[]) {
  const paths: string[] = []
  let area = ''
  let start = 0
  let previous: Point | null = null
  for (const p of [...points, null]) {
    if (!p) {
      if (previous) area += `${paths.at(-1)} L${previous.x},${height} H${start} Z `
    } else if (previous) {
      const mid = (previous.x + p.x) / 2
      paths[paths.length - 1] += ` C${mid},${previous.y} ${mid},${p.y} ${p.x},${p.y}`
    } else {
      start = p.x
      paths.push(`M${p.x},${p.y}`)
    }
    previous = p
  }
  return { area, line: paths.join(' ') }
}

function Chart({ history, id }: { history: Snapshot[]; id: string }) {
  const [hover, setHover] = useState<number | null>(null)
  const end = history.at(-1)!.sampledAt
  const data = history.filter(f => end - f.sampledAt <= span).map(frame => ({
    x: (1 - (end - frame.sampledAt) / span) * width,
    time: frame.sampledAt, nic: frame.interfaces.find(item => item.id === id),
  }))
  const peak = Math.max(1, ...data.flatMap(p => directions.map(k => p.nic?.[k] ?? 0)))
  const step = 10 ** Math.floor(Math.log10(peak))
  const max = Math.ceil(peak / step) * step
  const target = hover == null ? null : data.reduce((a, b) => Math.abs(a.x - hover) < Math.abs(b.x - hover) ? a : b)
  const axis = [1, 0.75, 0.5, 0.25, 0]
  const unit = 1000 ** Math.min(3, Math.floor(Math.log10(max) / 3))
  return <div className="plot">
    <div className="y-axis">{axis.map(v => <span key={v}>{Number((v * max / unit).toFixed(2))}</span>)}</div>
    <div className="graph" onPointerLeave={() => setHover(null)} onPointerMove={e => {
      const box = e.currentTarget.getBoundingClientRect()
      setHover((e.clientX - box.left) / box.width * width)
    }}>
      <svg role="img" aria-label={`最近 60 秒上下行速率，单位 ${rate(max)[1]}`} preserveAspectRatio="none" viewBox={`0 0 ${width} ${height}`}>
        {axis.map(v => <path key={v} d={`M0 ${v * height}h${width}`} stroke="#dfe6f0" strokeDasharray="3 4" />)}
        {directions.map(key => {
          const points = data.flatMap((d, i) => {
            const speed = d.nic?.[key]
            const point = speed == null ? null : { x: d.x, y: (1 - speed / max) * height }
            return i && d.time - data[i-1].time > 5000 ? [null, point] : [point]
          })
          const { line, area } = curves(points)
          return <g key={key} className={key}>
            <defs><linearGradient id={key} x1="0" y1="0" x2="0" y2="1">
              <stop stopColor="currentColor" stopOpacity=".22"/><stop offset="1" stopColor="currentColor" stopOpacity=".015"/>
            </linearGradient></defs>
            <path fill={`url(#${key})`} d={area}/>
            <path fill="none" d={line} stroke="currentColor" strokeWidth="2.3" vectorEffect="non-scaling-stroke"/>
          </g>
        })}
        {target && <path d={`M${target.x} 0v${height}`} stroke="#72839c" strokeDasharray="4 3"/>}
      </svg>
      {target && <div className="tooltip" style={{ left: `${target.x / width * 100}%`, transform: target.x > width / 2 ? 'translateX(-100%)' : '' }}>
        {clock(target.time)}<br/>下载 {rate(target.nic?.rxBps).join(' ')}<br/>上传 {rate(target.nic?.txBps).join(' ')}
      </div>}
      <div className="x-axis">{[60, 45, 30, 15, 0].map(t => <span key={t}>{t ? `-${t}s` : '现在'}</span>)}</div>
    </div>
    <small className="axis-unit">{rate(max)[1]}</small>
  </div>
}

interface Props {
  history: Snapshot[]; interfaces: Nic[]; warning: string
  selected?: Nic; select: (id: string) => void
}
export default function Traffic({ history, interfaces, selected, select, warning }: Props) {
  return <section className="panel traffic">
    <div className="panel-head"><h2>实时流量</h2>
      {selected && <label className="picker"><select aria-label="网络接口" value={selected.id} onChange={e => select(e.target.value)}>
        {interfaces.map(nic => <option key={nic.id} value={nic.id}>{nic.name}</option>)}
      </select><ChevronDown size={14}/></label>}
    </div>
    {selected ? <>
      <div className="speeds">{directions.map((key, index) => {
        const [value, unit] = rate(selected[key])
        const Arrow = index ? ArrowUp : ArrowDown
        return <div className={key} key={key}><span className="speed-label"><Arrow size={15} strokeWidth={2.6}/>{index ? '上传' : '下载'}</span>
          <strong>{value}</strong> <small>{unit}</small></div>
      })}</div>
      <Chart history={history} id={selected.id}/>
    </> : <div className="empty"><Radio/>{warning || (history.length ? '未发现网络接口' : '正在读取网络接口…')}</div>}
  </section>
}
