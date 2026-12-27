import { useState, type FormEvent } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Download, FileLock2, FolderOpen, ShieldCheck } from 'lucide-react'

const mac = /Mac/i.test(navigator.platform)

export function MigrationPanel() {
  const [saving, setSaving] = useState(!mac)
  const [proxy, setProxy] = useState(true)
  const [codex, setCodex] = useState(true)
  const [macOnly, setMacOnly] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState('')
  const [error, setError] = useState('')
  function clear() {
    setError('')
    setResult('')
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    clear()
    const form = event.currentTarget
    const input = new FormData(form)
    const password = String(input.get('password') ?? '')
    if (Array.from(password.trim()).length < 12) return setError('请使用至少 12 个字符的迁移密码。')
    if (saving && password !== input.get('repeat')) return setError('两次输入的密码不一致。')
    setBusy(true)
    try {
      const message = await invoke<string>('migrate_config', {
        options: { export: saving, proxy, codex, macOnly: proxy && macOnly }, password,
      })
      setResult(message)
    } catch (reason) {
      setError(typeof reason === 'string' && !reason.includes('invoke') ? reason : '迁移未完成，请检查所选文件和本机配置。')
    } finally {
      form.querySelectorAll<HTMLInputElement>('input[type=password]').forEach(field => { field.value = '' })
      setBusy(false)
    }
  }
  return <div className="transfer">
    <div className="panel-head">
      <span className="mark proxy"><FileLock2 size={19}/></span><h2 className="grow">配置迁移</h2>
      {!mac && <div className="transfer-mode">{[true, false].map(mode =>
        <button key={String(mode)} type="button" disabled={busy} aria-pressed={mode === saving}
          onClick={() => { clear(); setSaving(mode) }}>{mode ? '导出' : '导入'}</button>)}</div>}
    </div>
    <p>{saving ? '将已保存的配置打包为一个加密的 .netdock 文件。未保存的编辑不会导出。'
      : '输入迁移密码并选择 .netdock 文件。校验后会列出导入内容，确认前不会写入配置。'}</p>
    <form onSubmit={submit} key={String(saving)} autoComplete="off">
      <fieldset disabled={busy} onChange={clear}>
        <legend>{saving ? '导出范围' : '导入范围'}</legend>
        <label className="transfer-item">
          <input type="checkbox" checked={proxy} onChange={event => setProxy(event.target.checked)}/>
          <span><b>sing-box</b><small>订阅链接、节点和 ISP 认证、线路选择、分流规则、端口与 SRS 规则库</small></span>
        </label>
        {proxy && saving && <label className="transfer-slim">
          <input type="checkbox" checked={macOnly} onChange={event => setMacOnly(event.target.checked)}/>
          仅用于 Mac，省略 Windows 内核（约 52 MiB）</label>}
        <label className="transfer-item">
          <input type="checkbox" checked={codex} onChange={event => setCodex(event.target.checked)}/>
          <span><b>Codex 公司 API</b><small>{mac ? '将公司服务商、密钥与模型设置合并到本机 config.toml，保留项目和插件。' :
            saving ? '包括公司服务商、API 密钥和模型清单。请确认允许在目标设备使用。' :
            '写入 netdock/api.toml。导入后从 Codex 面板切换到公司 API。'}</small></span>
        </label>
        <p className="transfer-note"><ShieldCheck size={16}/>不迁移 OpenConnect、登录会话、证书文件、日志和系统运行状态。</p>
        <div className="transfer-fields">
          <label>迁移密码<input type="password" name="password" required maxLength={128}
            autoComplete={saving ? 'new-password' : 'off'} placeholder={saving ? '至少 12 个字符' : '导出时设置的密码'}/></label>
          {saving && <label>确认密码<input type="password" name="repeat" autoComplete="new-password" required maxLength={128} placeholder="再次输入迁移密码"/></label>}
        </div>
        <small>{saving ? '忘记密码无法恢复。请将密码和文件分开保管，只在可信设备上传输。' :
          mac ? 'Mac 生成双入口 config.json，需自备 sing-box 1.13.14。不会接管系统代理或启动 TUN。' :
          '导入代理前请停止目标机的托管代理。原文件会保留为 .bak，导入后需手动启动。'}</small>
        <div className="app-buttons">
          <button className="primary" disabled={busy || (!proxy && !codex)}>
            {saving ? <Download size={16}/> : <FolderOpen size={16}/>}
            {busy ? '正在处理…' : saving ? '选择位置并加密导出' : '选择文件并预览'}
          </button>
        </div>
      </fieldset>
    </form>
    {result && <p role="status">{result}</p>}
    {error && <p role="alert">{error}</p>}
  </div>
}
