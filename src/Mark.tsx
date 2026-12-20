import { Aperture, CodeXml, Gamepad2, Orbit, ShieldCheck, Waypoints, type LucideIcon } from 'lucide-react'
import type { AppId } from './model'

const icons: Record<AppId, LucideIcon> = {
  claude: Aperture, anti: Orbit, codex: CodeXml,
  singbox: Waypoints, vpn: ShieldCheck, game: Gamepad2,
}
export function Mark({ id }: { id: AppId }) {
  const Icon = icons[id]
  return <span className={`mark ${id}`}><Icon size={19} strokeWidth={2.1}/></span>
}
