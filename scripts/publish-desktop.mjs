import { copyFileSync, renameSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'

if (process.platform === 'win32') {
  const target = process.env.CARGO_TARGET_DIR || 'src-tauri/target'
  const source = resolve(target, 'debug/netdock.exe')
  const destination = resolve('netdock.exe')
  const temporary = destination + '.' + process.pid + '.tmp'
  try {
    copyFileSync(source, temporary)
    renameSync(temporary, destination)
    console.log('桌面试用版已更新：', destination)
  } catch (error) {
    if (['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) {
      console.error('无法替换 netdock.exe。若旧版正在运行，请从系统托盘退出 NetDock 后重新构建。')
    }
    throw error
  } finally {
    rmSync(temporary, { force: true })
  }
}
