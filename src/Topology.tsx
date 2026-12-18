import { useState } from 'react'
import { Aperture, Bot, Box, Cable, ChevronRight, Globe, Cloud, CodeXml, Earth, Gamepad2, LockKeyhole, Network, Orbit, ShieldCheck, Waypoints, type LucideIcon } from 'lucide-react'
import { clientIds, clients, routeFor, services, type Client, type Routes, type Running, type Service } from './model'

const icons: Record<Client | Service, LucideIcon> = {
  browser: Globe, claude: Aperture, anti: Orbit, codex: CodeXml,
  proxy: Waypoints, vpn: ShieldCheck, rules: Cable, game: Gamepad2,
}
export function Mark({ id }: { id: Service | Client }) {
  const Icon = icons[id]
  return <span className={`mark ${id}`}><Icon size={19} strokeWidth={2.1}/></span>
}
export function Status({ active, name }: { active: boolean; name: string }) {
  return <span className={`status ${active ? 'on' : ''}`}>{active ? name : '未运行'}</span>
}

const hubs = ['proxy', 'rules', 'vpn'] as const
const exits = { proxy: Earth, rules: Cloud, vpn: LockKeyhole }
const row = (i: number, count: number) => (i + 0.5) * 100 / count
function Link({ from, to, state }: { from: number; to: number; state: string }) {
  return <path className={state} d={`M0 ${from} C44 ${from} 56 ${to} 100 ${to}`} vectorEffect="non-scaling-stroke"/>
}
export function Topology({ routes, running, open }: {
  routes: Routes; running: Running; open: (id: Service) => void
}) {
  const [focus, setFocus] = useState<Service | null>(null)
  const style = (id: Service, observed: boolean) => {
    if (focus && id !== focus) return 'dim'
    if (!running[id]) return 'waiting'
    return observed ? 'observed' : 'expected'
  }
  const actions = (id: Service) => ({ onMouseEnter: () => setFocus(id), onMouseLeave: () => setFocus(null), onClick: () => open(id) })
  return <section className="panel topology">
    <div className="panel-head"><h2>连接拓扑</h2>
      <div className="legend"><span>已观测</span><span>预期路径</span><span>等待中</span></div>
    </div>
    <div className="diagram">
      <div className="lane"><h3><Bot/>应用</h3>
        {clientIds.map(id => <button key={id} {...actions(routeFor(id, routes))}>
          <Mark id={id}/>{clients[id]}<ChevronRight className="end"/>
        </button>)}
      </div>
      <svg aria-hidden="true" viewBox="0 0 100 100" preserveAspectRatio="none">
        {clientIds.map((id, i) => {
          const target = routeFor(id, routes)
          return <Link key={id} from={row(i, clientIds.length)} to={row(hubs.indexOf(target), hubs.length)} state={style(target, id === 'browser' || id === 'anti')}/>
        })}
      </svg>
      <div className="lane"><h3><Box/>接入工具</h3>
        {hubs.map(id => <button key={id} {...actions(id)}>
          <Mark id={id}/>{services[id].name}<i className={running[id] ? 'ready' : ''} aria-label={running[id] ? '就绪' : '等待中'}/>
        </button>)}
      </div>
      <svg aria-hidden="true" viewBox="0 0 100 100" preserveAspectRatio="none">
        {hubs.map((id, i) => <Link key={id} from={row(i, hubs.length)} to={row(i, hubs.length)} state={style(id, false)}/>)}
      </svg>
      <div className="lane"><h3><Network/>网络出口</h3>
        {hubs.map(id => {
          const Icon = exits[id]
          return <button key={id} {...actions(id)}><Icon size={18}/>{services[id].exit}<small>{running[id] ? '预期' : '等待中'}</small></button>
        })}
      </div>
    </div>
  </section>
}
