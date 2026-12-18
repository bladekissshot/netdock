export const services = {
  proxy: { name: 'v2rayN', kind: '网络代理', exit: '通用代理', status: '运行中' },
  vpn: { name: 'OpenConnect', kind: 'VPN 隧道', exit: '专用网络', status: '已连接' },
  rules: { name: 'Proxifier', kind: '应用分流', exit: '指定代理', status: '运行中' },
  game: { name: '网易 UU', kind: '游戏加速', exit: '加速网络', status: '运行中' },
}
export const clients = {
  browser: '浏览器', claude: 'Claude Code', anti: 'Antigravity', codex: 'Codex',
}
export const managed = ['proxy', 'vpn', 'rules'] as const
export const linked = ['codex', 'claude', 'anti', 'game'] as const
export type Managed = typeof managed[number]
export type Linked = typeof linked[number]
export type AppId = Managed | Linked
export const products = { ...services, codex: { name: clients.codex }, claude: { name: clients.claude }, anti: { name: clients.anti } }
export const isManaged = (id: AppId): id is Managed => managed.some(item => item === id)
export const scenes = {
  daily: { name: '日常', proxy: true, vpn: false, rules: true },
  work: { name: '办公', proxy: true, vpn: true, rules: true },
  play: { name: '游戏', proxy: true, vpn: false, rules: false },
}
export type Service = keyof typeof services
export type Client = keyof typeof clients
export type Profile = 'codex' | 'claude'
export type Routes = Record<Profile, 'vpn' | 'proxy'>
export type Running = Record<Service, boolean>
export const serviceIds = Object.keys(services) as Service[]
export const clientIds = Object.keys(clients) as Client[]
export const sceneIds = Object.keys(scenes) as (keyof typeof scenes)[]
export const nativeChoice = { proxy: '官方订阅', vpn: '工作 API' }
export function routeFor(id: Client, routes: Routes) {
  return id === 'browser' ? 'proxy' : id === 'anti' ? 'rules' : routes[id]
}
export const clock = (time: number) => new Date(time).toLocaleTimeString('zh-CN', { hour12: false })
