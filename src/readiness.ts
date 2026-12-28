// Only the backend can authorize a launch. The UI never equates process state with reachability.
export type Policy = 'manual' | 'onStart' | 'maintain'
export type Phase = 'checking' | 'idle' | 'external' | 'starting' | 'managed' | 'paused' | 'backoff' | 'blocked' | 'stopping' | 'stopFailed'
export const policies: Record<Policy, string> = { manual: '手动连接', onStart: '启动时连接一次', maintain: '常驻时保持连接' }
export const phases: Record<Phase, string> = { checking: '正在预检', idle: '待命', external: '外部实例 · 仅观察', starting: '正在发起连接', managed: '已托管进程', paused: '本次已暂停', backoff: '等待重试', blocked: '自动操作已暂停', stopping: '正在收尾', stopFailed: '暂未确认停止' }
export type Reachability = 'unknown' | 'initializing' | 'checking' | 'connected' | 'unreachable' | 'unconfigured'
export type Instance = 'idle' | 'gui' | 'cli' | 'both' | 'unknown'
export interface Environment {
  instance: Instance
  installationError: string | null
  readOnly: boolean
}
export interface ConnectionState extends Environment {
  plan: import('./ocProfile').Plan | null
  username: string | null
  revision: string | null
  pinned?: boolean
  policy: Policy
  notice: string | null
}

export function readiness(s: ConnectionState, reachability: Reachability = 'unknown') {
  if (s.instance === 'unknown') return { stage: 'blocked', label: '进程状态未知', hint: '无法确认是否已有连接，请刷新后再试。' }
  if (s.instance === 'both') return { stage: 'blocked', label: '检测到两个客户端', hint: '多个客户端正在运行，请先核对现有会话。' }
  if (s.instance === 'cli') {
    if (reachability === 'initializing') return { stage: 'verify', label: '初始化中', hint: '' }
    if (reachability === 'connected') return { stage: 'connected', label: '已连通', hint: '' }
    const label = reachability === 'unreachable' ? '检测未通过' : reachability === 'unconfigured' ? '未配置检测目标' : reachability === 'checking' ? '检测中' : 'CLI 运行中'
    return { stage: 'verify', label, hint: '' }
  }
  if (s.installationError !== null) return { stage: 'install', label: '检查 CLI 安装', hint: s.installationError }
  if (s.readOnly) return { stage: 'blocked', label: '只读环境', hint: '请使用打包后的 NetDock 桌面程序管理连接。' }
  if (!s.plan || !s.revision) return { stage: 'configure', label: '设置连接方案', hint: '先保存方案，不会发起连接。首次切换建议使用交互登录。' }
  if (s.pinned === false) return { stage: 'configure', label: '程序校验未通过', hint: '请先确认 CLI 的来源和版本，再重新保存连接方案。' }
  if (s.instance !== 'idle') return { stage: 'blocked', label: '外部 GUI 正在运行', hint: '已保护现有连接。仅在准备好回退后，从托盘退出 GUI 再手动连接。' }
  return { stage: 'ready', label: '可以发起连接', hint: s.pinned === undefined && s.plan.options.remember ? '使用钥匙串中的密码，动态码按网关提示输入。' : '需要动态码时选交互登录，按系统安全窗口提示验证。' }
}
