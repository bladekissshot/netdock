import { invoke, isTauri } from '@tauri-apps/api/core'
import { useEffect, useState } from 'react'

export const desktop = isTauri()
export interface Nic {
  id: string
  name: string
  rxBps: number | null
  txBps: number | null
}
export interface Snapshot { sampledAt: number; interfaces: Nic[] }
export const interval = 2000
export const samples = 31
const wave = [2.4, 2, 3.4, 2.9, 5.2, 5.9, 4.1, 3.6, 4.5, 3.2, 3.3, 4.4, 7, 6.1, 4.2, 3.7, 4.8, 6.9, 8.7, 7.9, 5.5, 5.1, 3.7, 4.9, 4.3, 5.8, 6.4, 5.9, 7.8, 6.9, 6.28]
function example(tick: number, sampledAt: number): Snapshot {
  const point = (offset: number) => wave[(tick + offset) % wave.length] * 1e6
  return { sampledAt, interfaces: [
    { id: 'wifi', name: 'Wi-Fi', rxBps: point(0), txBps: point(4) / 3 },
    { id: 'tunnel', name: 'VPN 隧道', rxBps: point(10) / 5, txBps: point(18) / 9 },
  ] }
}

// Separate live and sample histories. Missing readings must not turn into zeroes.
export function useNetwork(demo: boolean) {
  const [history, setHistory] = useState<Snapshot[]>(() => demo ? Array.from({ length: samples },
    (_, i) => example(i, Date.now() - interval * (samples - 1 - i))) : [])
  const [error, setError] = useState(false)
  useEffect(() => {
    let stopped = false
    let pending = false
    let tick = samples
    const sample = async () => {
      if (pending) return
      pending = true
      try {
        const frame = demo ? example(tick++, Date.now()) : await invoke<Snapshot>('network_snapshot')
        if (stopped) return
        setHistory(previous => [...previous, frame].filter(f => frame.sampledAt - f.sampledAt < samples * interval).slice(-samples))
        setError(false)
      } catch {
        if (!stopped) setError(true)
      } finally {
        pending = false
      }
    }
    if (!demo) void sample()
    const timer = window.setInterval(sample, interval)
    return () => { stopped = true; clearInterval(timer) }
  }, [demo])
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), interval)
    return () => clearInterval(timer)
  }, [])
  const latest = history.at(-1)
  const stale = latest && now - latest.sampledAt > 15000
  const warning = error ? '无法读取网络接口，正在重试' : stale ? '采样已过期，等待更新' : ''
  return { history, warning, interfaces: warning ? [] : latest?.interfaces ?? [] }
}

export function rate(bps: number | null | undefined) {
  if (bps == null) return ['—', '']
  const scale = bps >= 1e9 ? 3 : bps >= 1e6 ? 2 : bps >= 1e3 ? 1 : 0
  return [(bps / 1000 ** scale).toFixed(scale ? 2 : 0), ['B/s', 'KB/s', 'MB/s', 'GB/s'][scale]]
}
