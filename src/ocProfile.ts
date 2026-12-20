export const protocols = {
  anyconnect: 'Cisco AnyConnect / OpenConnect', nc: 'Juniper Network Connect',
  pulse: 'Pulse / Ivanti', gp: 'GlobalProtect', f5: 'F5 BIG-IP', fortinet: 'Fortinet', array: 'Array',
}
export interface Options {
  name: string
  protocol: keyof typeof protocols
  interfaceName: string
  reconnectSeconds: number
  disableUdp: boolean
  logLevel: 'default' | 'quiet' | 'verbose'
  minimize: boolean
  remember: boolean
  proxy: string | null
  caFile: string
  serverPin: string
  certificate: string
  keyFile: string
  systemId: string
}
export interface Plan { target: string; group: string; options: Options }
export interface Draft extends Plan { username: string }
export function newDraft(): Draft {
  return {
    target: '', group: '', username: '',
    options: {
      name: 'OpenConnect', protocol: 'anyconnect', interfaceName: '', reconnectSeconds: 300,
      disableUdp: false, logLevel: 'default', minimize: false, remember: false,
      proxy: '', caFile: '', serverPin: '', certificate: '', keyFile: '', systemId: '',
    },
  }
}
export function normalizeGateway(value: string) {
  const target = value.trim()
  return !target || target.includes('://') ? target : `https://${target}`
}
