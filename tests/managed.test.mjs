import { test } from 'node:test'
import assert from 'node:assert/strict'
import { linked, managed, isManaged } from '../src/model.ts'
import { readiness } from '../src/readiness.ts'

const prepared = {
  instance: 'idle', installationError: null, readOnly: false,
  plan: { target: 'https://example.invalid', group: '' }, revision: 'saved',
  policy: 'manual', pinned: true, notice: null,
}

test('Codex configuration joins the managed network services; other linked apps stay isolated', () => {
  assert.deepEqual([...managed].sort(), ['codex','singbox', 'vpn'])
  assert.deepEqual(linked, ['claude', 'anti', 'game'])
  for (const id of linked) assert.equal(isManaged(id), false)
})

test('setup precedes switching away from the GUI; a running CLI is never proof of connectivity', () => {
  const gui = { ...prepared, instance: 'gui' }
  assert.equal(readiness({ ...gui, installationError: 'missing', plan: null }).stage, 'install')
  assert.equal(readiness({ ...gui, plan: null }).stage, 'configure')
  assert.equal(readiness(gui).stage, 'blocked')
  assert.equal(readiness({ ...gui, instance: 'cli' }).stage, 'verify')
})

test('only a positive result on a live CLI gets the concise connected badge', () => {
  const cli = { ...prepared, instance: 'cli' }
  assert.equal(readiness(cli, 'initializing').label, '初始化中')
  assert.deepEqual(readiness(cli, 'connected'), { stage: 'connected', label: '已连通', hint: '' })
  for (const result of ['unknown', 'unreachable', 'checking', 'unconfigured', undefined]) {
    assert.notEqual(readiness(cli, result).stage, 'connected')
  }
  for (const instance of ['idle', 'gui', 'both', 'unknown']) {
    assert.notEqual(readiness({ ...prepared, instance }, 'connected').stage, 'connected')
  }
})

test('manual launch requires complete state, idle process check and matching executable', () => {
  assert.equal(readiness(prepared).stage, 'ready')
  for (const change of [{ instance: 'unknown' }, { instance: 'both' }, { instance: 'gui' }, { instance: 'cli' },
    { instance: undefined }, { installationError: 'missing' }, { readOnly: true }, { pinned: false }, { revision: null }, { plan: null }]) {
    assert.notEqual(readiness({ ...prepared, ...change, policy: 'maintain' }).stage, 'ready')
  }
})
