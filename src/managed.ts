import type { Managed } from './model'

// In-memory adapter for the demo only. The real clients have no verified exclusive
// transaction API yet, so the desktop binding deliberately exposes no config write.
export type Preset = 'primary' | 'secondary'
export type Config = { revision: number; preset: Preset }
type Session = { source: 'netdock' | 'native'; base: number; draft: Preset }
export interface ManagedState {
  committed: Config
  live: Preset
  session?: Session
  blocked?: boolean
}
export type Operation =
  | { type: 'begin'; source: Session['source'] }
  | { type: 'edit'; draft: Preset }
  | { type: 'cancel' | 'commit' | 'mismatch' | 'restore' }

function initial(): ManagedState {
  return { committed: { revision: 1, preset: 'primary' }, live: 'primary' }
}
export function initialConfigs(): Record<Managed, ManagedState> {
  return { proxy: initial(), vpn: initial(), rules: initial() }
}
export const ready = (state: ManagedState) => !state.session && !state.blocked && state.live === state.committed.preset

export function transition(state: ManagedState, action: Operation): ManagedState {
  const { committed, session } = state
  if (action.type === 'restore' && state.blocked) {
    // Simulated client confirms a rollback to the last committed configuration.
    return { committed, live: committed.preset }
  }
  if (action.type === 'begin' && ready(state)) {
    return { ...state, session: { source: action.source, base: committed.revision, draft: committed.preset } }
  }
  if (!session || state.blocked) return state
  switch (action.type) {
    case 'edit': return { ...state, session: { ...session, draft: action.draft } }
    case 'cancel': return { committed, live: state.live }
    case 'commit':
    case 'mismatch': {
      const readback = action.type === 'commit' ? session.draft : session.draft === 'primary' ? 'secondary' : 'primary'
      if (session.base !== committed.revision || state.live !== committed.preset || readback !== session.draft) {
        return { committed, live: readback, blocked: true }
      }
      return { committed: { revision: committed.revision + 1, preset: readback }, live: readback }
    }
    default: return state
  }
}
