import { useEffect, useRef, useState } from 'react'
import { Activity, RefreshCw } from 'lucide-react'
import { testLines } from './singbox'

// A hop can appear both as a standalone proxy and behind several ISP labels.
const key = (landing: string | null, id: string) => JSON.stringify([landing, id])
const batchSize = 8
type Job = { stop: boolean }
type Progress = {
  label: string; done: number; total: number; passed: number
  pending: Set<string>; stopping?: boolean; error?: string
}

export function useLineTests(revision: number) {
  const [samples, setSamples] = useState(new Map<string, number | null>())
  const [progress, setProgress] = useState<Progress>()
  const job = useRef<Job | null>(null)
  useEffect(() => {
    setSamples(new Map())
    setProgress(undefined)
    return () => { job.current = null }
  }, [revision])

  async function run(landing: string | null, ids: string[]) {
    if (job.current || !ids.length) return
    const current = job.current = { stop: false }
    const label = landing === null ? 'Proxy' : 'ISP'
    const total = ids.length
    let done = 0, passed = 0
    try {
      while (done < total && !current.stop) {
        const batch = ids.slice(done, done + batchSize)
        const pending = new Set(batch.map(id => key(landing, id)))
        setProgress({ label, done, total, passed, pending })
        const times = await testLines(landing, batch)
        if (current !== job.current) return
        setSamples(prev => {
          const next = new Map(prev)
          batch.forEach((id, i) => next.set(key(landing, id), times[i]))
          return next
        })
        passed += times.filter(ms => ms !== null).length
        done += batch.length
      }
      setProgress({ label, done, total, passed, pending: new Set() })
    } catch (e) {
      if (current === job.current) setProgress({ label, done, total, passed, pending: new Set(),
        error: typeof e === 'string' && !e.includes('invoke') ? e : '线路测试未完成，请重试。' })
    } finally {
      if (current === job.current) job.current = null
    }
  }
  function stop() {
    if (job.current) job.current.stop = true
    setProgress(p => p && { ...p, stopping: true })
  }
  return { samples, progress, busy: !!progress?.pending.size, run, stop }
}
export type LineTests = ReturnType<typeof useLineTests>

export function TestLine({ tests, landing, id, name, label = '测试' }: {
  tests: LineTests; landing: string | null; id: string; name: string; label?: string
}) {
  const k = key(landing, id)
  const ms = tests.samples.get(k)
  const pending = tests.progress?.pending.has(k)
  const result = pending ? '测试中' : ms === undefined ? label : ms === null ? '不通' : ms + ' ms'
  const hint = (ms === undefined ? '测试' : '重新测试') + name + ' · Google HTTPS 204，不切换线路'
  return <button className="sb-test-line" disabled={tests.busy} title={hint}
    aria-label={hint + ' · ' + result} data-state={pending || ms === undefined ? '' : ms === null ? 'fail' : 'ok'}
    onClick={() => tests.run(landing, [id])}>
    {ms === undefined || pending ? <Activity size={14}/> : <RefreshCw size={12}/>}{result}
  </button>
}

export function TestBatch({ tests, landing, ids }: { tests: LineTests; landing: string | null; ids: string[] }) {
  const p = tests.progress
  return <div className="sb-test-bar">
    <small role={p?.error ? 'alert' : 'status'}>{p?.error || (p
      ? <>{p.label} {tests.busy ? '测试中' : p.done < p.total ? '已停止' : '已完成'} {p.done}/{p.total} · <b>{p.passed} 通</b> · {p.done - p.passed} 不通</>
      : 'Google HTTPS 204 · 测试不切换线路')}</small>
    {tests.busy ? p && p.total > batchSize && <button className="link" disabled={p.stopping} onClick={tests.stop}>
      {p.stopping ? '本批结束后停止' : '停止批量测试'}</button> :
      <button className="link" disabled={!ids.length} title="测试当前分组和搜索结果中的所有线路"
        onClick={() => tests.run(landing, ids)}><Activity size={14}/>批量测试 ({ids.length})</button>}
  </div>
}
