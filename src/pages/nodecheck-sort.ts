const HEAD_STATE_KEY = 'proxy-head-state'
const REGION_ALIAS_SUFFIX = '（体检）'

const isPlainRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isAppliedGroup = (
  groupName: string,
  baseNames: ReadonlySet<string>,
): boolean => {
  if (baseNames.has(groupName)) return true
  for (const base of baseNames) {
    const prefix = `${base}${REGION_ALIAS_SUFFIX}`
    if (!groupName.startsWith(prefix)) continue
    const suffix = groupName.slice(prefix.length)
    if (suffix === '' || /^ \d+$/.test(suffix)) return true
  }
  return false
}

export const resetAppliedGroupSort = (
  profileUid: string,
  groupNames: readonly string[],
  storage: Pick<Storage, 'getItem' | 'setItem'> = window.localStorage,
): boolean => {
  if (!profileUid || groupNames.length === 0) return false
  try {
    const raw = storage.getItem(HEAD_STATE_KEY)
    if (!raw) return false
    const data: unknown = JSON.parse(raw)
    if (!isPlainRecord(data)) return false
    const profileState = data[profileUid]
    if (!isPlainRecord(profileState)) return false

    const baseNames = new Set(groupNames)
    let changed = false
    for (const [groupName, headState] of Object.entries(profileState)) {
      if (
        isAppliedGroup(groupName, baseNames) &&
        isPlainRecord(headState) &&
        typeof headState.sortType === 'number' &&
        headState.sortType !== 0
      ) {
        headState.sortType = 0
        changed = true
      }
    }

    if (!changed) return false
    storage.setItem(HEAD_STATE_KEY, JSON.stringify(data))
    return true
  } catch (error) {
    console.error('重置分组排序状态失败', error)
    return false
  }
}
