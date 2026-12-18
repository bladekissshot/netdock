import { test } from 'node:test'
import assert from 'node:assert/strict'
import { initialConfigs, ready, transition } from '../src/managed.ts'
import { linked, managed, scenes, isManaged } from '../src/model.ts'

test('only managed applications are direct scene targets', () => {
  assert.deepEqual(managed, ['proxy', 'vpn', 'rules'])
  assert.deepEqual(linked, ['codex', 'claude', 'anti', 'game'])
  for (const id of linked) {
    assert.equal(isManaged(id), false)
    for (const scene of Object.values(scenes)) assert.equal(Object.hasOwn(scene, id), false)
  }
})

test('native edit is exclusive; draft is not published until verified', () => {
  const original = initialConfigs().vpn
  const editing = transition(original, { type: 'begin', source: 'native' })
  assert.equal(ready(editing), false)
  assert.equal(transition(editing, { type: 'begin', source: 'netdock' }), editing)
  const draft = transition(editing, { type: 'edit', draft: 'secondary' })
  assert.deepEqual(draft.committed, original.committed)
  assert.deepEqual(transition(draft, { type: 'cancel' }), original)
  const saved = transition(draft, { type: 'commit' })
  assert.deepEqual(saved.committed, { preset: 'secondary', revision: 2 })
  assert.equal(ready(saved), true)
  assert.equal(transition(saved, { type: 'commit' }), saved)
})

test('stale revision and unexpected readback both freeze further edits, not just a warning', () => {
  const original = initialConfigs().rules
  const editing = transition(original, { type: 'begin', source: 'netdock' })
  const changed = { ...editing, committed: { revision: 2, preset: 'secondary' } }
  for (const [state, type] of [[editing, 'mismatch'], [changed, 'commit']]) {
    const result = transition(state, { type })
    assert.equal(result.blocked, true)
    assert.equal(result.committed, state.committed)
    assert.equal(transition(result, { type: 'begin', source: 'native' }), result)
    assert.equal(ready(result), false)
    const restored = transition(result, { type: 'restore' })
    assert.equal(ready(restored), true)
    assert.equal(restored.live, state.committed.preset)
  }
})
