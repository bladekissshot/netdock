export const macOS = navigator.platform.startsWith('Mac')
export const credentialStore = macOS ? 'macOS 钥匙串' : 'Windows 凭据管理器'
export const tray = macOS ? '菜单栏' : '托盘'
