import { expect, test, vi } from 'vitest'

import { resetAppliedGroupSort } from './nodecheck-sort'

const createStorage = (initial: Record<string, string> = {}) => {
  const store = new Map(Object.entries(initial))
  const getItem = vi.fn((key: string) => store.get(key) ?? null)
  const setItem = vi.fn((key: string, value: string) => {
    store.set(key, value)
  })
  return { getItem, setItem, store }
}

const readSaved = (storage: ReturnType<typeof createStorage>) =>
  JSON.parse(storage.store.get('proxy-head-state') ?? '{}')

test('resets sortType to default on applied groups while preserving other HeadState fields', () => {
  const storage = createStorage({
    'proxy-head-state': JSON.stringify({
      'profile-1': {
        '🌟 纯净节点': {
          open: true,
          showType: true,
          sortType: 2,
          filterText: 'HK',
          testUrl: 'https://example.com',
        },
        美国: {
          open: false,
          showType: false,
          sortType: 1,
          filterText: '',
          testUrl: '',
        },
      },
    }),
  })

  const changed = resetAppliedGroupSort(
    'profile-1',
    ['🌟 纯净节点', '美国'],
    storage,
  )

  expect(changed).toBe(true)
  expect(storage.setItem).toHaveBeenCalledTimes(1)
  const saved = readSaved(storage)
  expect(saved['profile-1']['🌟 纯净节点']).toEqual({
    open: true,
    showType: true,
    sortType: 0,
    filterText: 'HK',
    testUrl: 'https://example.com',
  })
  expect(saved['profile-1'].美国).toEqual({
    open: false,
    showType: false,
    sortType: 0,
    filterText: '',
    testUrl: '',
  })
})

test('resets aliased collision group names and leaves unrelated groups untouched', () => {
  const storage = createStorage({
    'proxy-head-state': JSON.stringify({
      'profile-1': {
        '台湾（体检）': { sortType: 2 },
        '台湾（体检） 2': { sortType: 1 },
        'Google（体检）': { sortType: 2 },
        '台湾（体检） extra': { sortType: 2 },
        '⚡ 全部节点': { sortType: 2 },
        手动分组: { sortType: 1 },
      },
    }),
  })

  const changed = resetAppliedGroupSort(
    'profile-1',
    ['台湾', 'Google'],
    storage,
  )

  expect(changed).toBe(true)
  const saved = readSaved(storage)
  expect(saved['profile-1']['台湾（体检）'].sortType).toBe(0)
  expect(saved['profile-1']['台湾（体检） 2'].sortType).toBe(0)
  expect(saved['profile-1']['Google（体检）'].sortType).toBe(0)
  expect(saved['profile-1']['台湾（体检） extra'].sortType).toBe(2)
  expect(saved['profile-1']['⚡ 全部节点'].sortType).toBe(2)
  expect(saved['profile-1'].手动分组.sortType).toBe(1)
})

test('leaves other profiles untouched', () => {
  const storage = createStorage({
    'proxy-head-state': JSON.stringify({
      'profile-1': {
        '🌟 纯净节点': { sortType: 2 },
      },
      'profile-2': {
        '🌟 纯净节点': { sortType: 2 },
      },
    }),
  })

  const changed = resetAppliedGroupSort('profile-1', ['🌟 纯净节点'], storage)

  expect(changed).toBe(true)
  const saved = readSaved(storage)
  expect(saved['profile-1']['🌟 纯净节点'].sortType).toBe(0)
  expect(saved['profile-2']['🌟 纯净节点'].sortType).toBe(2)
})

test('returns false without writing when already default or storage is missing/malformed', () => {
  const alreadyZero = createStorage({
    'proxy-head-state': JSON.stringify({
      'profile-1': {
        '🌟 纯净节点': { sortType: 0 },
      },
    }),
  })
  expect(resetAppliedGroupSort('profile-1', ['🌟 纯净节点'], alreadyZero)).toBe(
    false,
  )
  expect(alreadyZero.setItem).not.toHaveBeenCalled()

  const missing = createStorage()
  expect(resetAppliedGroupSort('profile-1', ['🌟 纯净节点'], missing)).toBe(
    false,
  )
  expect(missing.setItem).not.toHaveBeenCalled()

  const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  const malformed = createStorage({ 'proxy-head-state': '{bad json' })
  expect(resetAppliedGroupSort('profile-1', ['🌟 纯净节点'], malformed)).toBe(
    false,
  )
  expect(malformed.setItem).not.toHaveBeenCalled()
  errorSpy.mockRestore()

  const nonObject = createStorage({ 'proxy-head-state': '[]' })
  expect(resetAppliedGroupSort('profile-1', ['🌟 纯净节点'], nonObject)).toBe(
    false,
  )
  expect(nonObject.setItem).not.toHaveBeenCalled()
})
