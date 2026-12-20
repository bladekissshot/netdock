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
export function useNetwork() {
  const [history, setHistory] = useState<Snapshot[]>([])
  const [error, setError] = useState(false)
  useEffect(() => {
    let stopped = false
    let pending = false
    const sample = async () => {
      if (pending) return
      pending = true
      try {
        const frame = await invoke<Snapshot>('network_snapshot')
        if (stopped) return
        setHistory(previous => [...previous, frame].filter(f => frame.sampledAt - f.sampledAt < samples * interval).slice(-samples))
        setError(false)
      } catch {
        if (!stopped) setError(true)
      } finally {
        pending = false
      }
    }
    void sample()
    const timer = window.setInterval(sample, interval)
    return () => { stopped = true; clearInterval(timer) }
  }, [])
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
