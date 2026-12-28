import { macOS } from './platform'
import { useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { FolderOpen, KeyRound, SlidersHorizontal, X } from 'lucide-react'
import { normalizeGateway, protocols, type Draft, type Options } from './ocProfile'

type FileKind = 'caFile' | 'certificate' | 'keyFile'
interface Props {
  initial: Draft; disabled: boolean; cancel?: () => void; save: (value: Draft) => void
}

export default function ConnectionForm({ initial, disabled, cancel, save }: Props) {
  const [draft, setDraft] = useState(initial)
  const [error, setError] = useState('')
  const [picking, setPicking] = useState(false)
  const o = draft.options
  const [system, setSystem] = useState(!!o.systemId)
  const [manualProxy, setManualProxy] = useState(!!o.proxy)
  function update(change: Partial<Options>) {
    setDraft(previous => ({ ...previous, options: { ...previous.options, ...change } }))
  }
  async function pick(kind: FileKind) {
    setPicking(true)
    setError('')
    try {
      const path = await invoke<string | null>('openconnect_file', { kind })
      if (path) update({ [kind]: path })
    } catch {
      setError('文件选择失败，请选择可访问的本地文件。')
    } finally { setPicking(false) }
  }
  function file(kind: FileKind, label: string, hint: string) {
    return <div className="oc-file"><label>{label}
      <input value={o[kind]} readOnly placeholder={hint} title={o[kind]}/></label>
      <button className="icon" type="button" aria-label={`选择${label}`} onClick={() => pick(kind)}><FolderOpen size={17}/></button>
      {o[kind] && <button className="icon" type="button" aria-label={`清除${label}`} onClick={() => update({ [kind]: '' })}><X size={16}/></button>}
    </div>
  }
  return <form className="oc-form" autoComplete="off" onSubmit={e => {
    e.preventDefault()
    if (disabled || picking) return
    if (manualProxy && !o.proxy?.trim()) { setError('请填写代理地址或选择不使用代理。'); return }
    if (system && !o.systemId.trim()) { setError('请填写 Windows 系统证书标识。'); return }
    if (o.caFile && o.serverPin.trim()) { setError('CA 和服务器公钥固定请选择其一。'); return }
    setError('')
    save({ target: normalizeGateway(draft.target), username: draft.username.trim(), group: draft.group.trim(),
      options: { ...o, name: o.name.trim(), interfaceName: o.interfaceName.trim(), serverPin: o.serverPin.trim(),
        systemId: o.systemId.trim(), proxy: o.proxy?.trim() ?? null } })
  }}>
    <fieldset disabled={disabled || picking}>
      <div className="oc-grid">
        <label>方案名称<input required maxLength={64} value={o.name} onChange={e => update({ name: e.target.value })}/></label>
        <label>VPN 协议<select value={o.protocol} onChange={e => update({ protocol: e.target.value as Options['protocol'] })}>
          {Object.entries(protocols).map(([value, text]) => <option value={value} key={value}>{text}</option>)}
        </select></label>
        <label className="wide">HTTPS 网关<input required maxLength={360} spellCheck={false} placeholder="vpn.example.invalid:443（自动补 https://）" value={draft.target}
          onBlur={e => setDraft({ ...draft, target: normalizeGateway(e.target.value) })}
          onChange={e => setDraft({ ...draft, target: e.target.value })}/></label>
        <label>用户名<input required maxLength={256} spellCheck={false} value={draft.username} onChange={e => setDraft({ ...draft, username: e.target.value })}/></label>
        <label>登录组（可选）<input maxLength={100} placeholder="对应 Groupname" value={draft.group} onChange={e => setDraft({ ...draft, group: e.target.value })}/></label>
      </div>
      <div className="oc-auth">
        <h3><KeyRound size={16}/>密码与动态码</h3>
        <label className="oc-check"><input type="checkbox" checked={o.remember} onChange={e => update({ remember: e.target.checked })}/>保存静态密码，允许一键连接（Batch mode）</label>
        <p>{o.remember ? '保存时在 系统安全弹窗输入静态密码，不要附加动态码。' : '仅保存配置和用户名，连接时在 系统安全窗口输入本次密码。'}{macOS ? '已保存密码时点「一键连接」，需要动态码时按提示输入。' : '首次登录或网关要求二次验证时，选「交互登录（动态码）」，按提示输入。'}免验证期由服务器决定，不保存验证码或种子。</p>
      </div>
      <details>
        <summary>证书与身份验证</summary>
        {file('caFile', 'CA 证书', '留空使用系统信任')}
        <label>服务器公钥指纹（可选）<input maxLength={72} spellCheck={false} value={o.serverPin} onChange={e => update({ serverPin: e.target.value })} placeholder="sha256:… 或 pin-sha256:…"/></label>
        <p>仅填写由管理员核实的完整 OpenConnect 公钥指纹。固定指纹会替代常规系统信任，不能与额外 CA 同时使用。</p>
        {!macOS && <label>客户端证书来源<select value={system ? 'system' : 'local'} onChange={e => {
          setSystem(e.target.value === 'system'); update({ certificate: '', keyFile: '', systemId: '' })
        }}><option value="local">本地证书（可留空）</option><option value="system">Windows 系统证书库</option></select></label>}
        {system ? <label>系统证书标识<input required pattern="[0-9A-Fa-f]{40}" maxLength={40} value={o.systemId} placeholder="40 位十六进制证书 ID" onChange={e => update({ systemId: e.target.value })}/></label>
          : <>{file('certificate', '用户证书', 'PEM / CRT / CER / DER / P12 / PFX')}{file('keyFile', '用户密钥', '单独存放时选择密钥文件')}</>}
        <p>仅引用证书路径或标识，不导入密钥内容。当前后台模式不支持额外的证书口令提示。</p>
      </details>
      <details>
        <summary><SlidersHorizontal size={15}/>网络、重连和日志</summary>
        <div className="oc-grid">
          <label>接口名称<input maxLength={100} placeholder="自动选择" value={o.interfaceName} onChange={e => update({ interfaceName: e.target.value })}/></label>
          <label>日志级别<select value={o.logLevel} onChange={e => update({ logLevel: e.target.value as Options['logLevel'] })}>
            <option value="default">应用默认</option><option value="quiet">仅错误</option><option value="verbose">详细（仅排查时）</option></select></label>
          <label>重连超时（秒）<input type="number" required min={0} max={86400} step={1} value={Number.isNaN(o.reconnectSeconds) ? '' : o.reconnectSeconds} onChange={e => update({ reconnectSeconds: e.target.valueAsNumber })}/></label>
          <label>DTLS 尝试周期<input readOnly value={o.disableUdp ? '已禁用' : macOS ? '由 CLI 决定' : '60 秒 · CLI 9.21 固定'}/></label>
          <label className="wide">vpnc 脚本<input readOnly value={macOS ? 'Homebrew · etc/vpnc/vpnc-script' : 'vpnc-script-win.js · 使用 CLI 安装目录默认脚本'}/></label>
          <label className="oc-check"><input type="checkbox" checked={o.disableUdp} onChange={e => update({ disableUdp: e.target.checked })}/>禁用 UDP（DTLS / ESP）</label>
          <label className="oc-check"><input type="checkbox" checked={o.minimize} onChange={e => update({ minimize: e.target.checked })}/>一键启动后最小化 NetDock</label>
          <label>使用代理<select value={manualProxy ? 'manual' : o.proxy === null ? 'inherit' : 'off'} onChange={e => {
            setManualProxy(e.target.value === 'manual'); update({ proxy: e.target.value === 'inherit' ? null : '' })
          }}><option value="off">不使用代理</option><option value="inherit">遵循 CLI 环境</option><option value="manual">手动指定</option></select></label>
          {manualProxy && <label>代理地址<input required maxLength={260} value={o.proxy ?? ''} onChange={e => update({ proxy: e.target.value })} placeholder="HTTP 或 SOCKS5，不能含账号密码"/></label>}
        </div>
        <p>诊断日志显示 CLI 的实际输出，包括网络地址。交互验证通过 系统安全窗口完成。脚本以管理员权限运行，不支持自定义命令。</p>
      </details>
      <p>保存会替换原方案、将运行策略重置为手动，不会连接或断开 VPN。用户名、网关和文件路径可能出现在本机进程参数中。</p>
      {error && <p role="alert">{error}</p>}
      <div className="app-buttons"><button className="primary" type="submit">{o.remember ? '输入静态密码并保存' : '保存方案'}</button>
        {cancel && <button type="button" className="secondary" onClick={cancel}>取消</button>}</div>
    </fieldset>
  </form>
}
