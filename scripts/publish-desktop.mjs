import { copyFileSync, renameSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'

function publish(directory, name, sourceName = name) {
  const source = resolve(directory, sourceName)
  const destination = resolve(name)
  const temporary = destination + '.' + process.pid + '.tmp'
  try {
    copyFileSync(source, temporary)
    renameSync(temporary, destination)
    console.log('桌面试用版已更新：', destination)
  } catch (error) {
    if (['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) {
      console.error('无法替换 ' + name + '。若旧版正在运行，请从系统托盘退出 NetDock 后重新构建。')
    }
    throw error
  } finally {
    rmSync(temporary, { force: true })
  }
}

// The Windows GNU build loads WebView2 dynamically from beside the executable.
const target = process.env.CARGO_TARGET_DIR || 'src-tauri/target'
const triple = process.env.CARGO_BUILD_TARGET
if (triple === 'x86_64-pc-windows-gnu') {
  const directory = resolve(target, triple, 'debug')
  publish(directory, 'WebView2Loader.dll')
  publish(directory, 'netdock-cli.exe', 'netdock.exe')
  publish(directory, 'netdock.exe')
} else if (process.platform === 'win32') {
  publish(resolve(target, 'debug'), 'netdock-cli.exe', 'netdock.exe')
  publish(resolve(target, 'debug'), 'netdock.exe')
}
