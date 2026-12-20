export const managed = ['vpn', 'singbox', 'codex'] as const
export const linked = ['claude', 'anti', 'game'] as const
export type Managed = typeof managed[number]
export type Linked = typeof linked[number]
export type AppId = Managed | Linked
export const products = {
  vpn: { name: 'OpenConnect', purpose: 'CLI 连接方案' },
  singbox: { name: 'sing-box', purpose: '节点、分流与应用 TUN' },
  codex: { name: 'Codex', purpose: '公司 API 与订阅切换' },
  claude: { name: 'Claude Code', purpose: 'CLI 发行版' },
  anti: { name: 'Antigravity', purpose: '未接入控制 API' },
  game: { name: '网易 UU', purpose: '未接入控制 API' },
}
export const isManaged = (id: AppId): id is Managed => managed.some(item => item === id)
export const clock = (time: number) => new Date(time).toLocaleTimeString('zh-CN', { hour12: false })
