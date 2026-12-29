import {
  CheckCircleOutlined,
  ErrorOutlined,
  ExpandMore,
  HelpOutlined,
  PlayArrowRounded,
  SaveOutlined,
  SearchRounded,
} from '@mui/icons-material'
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  FormControlLabel,
  LinearProgress,
  MenuItem,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

import { BasePage } from '@/components/base'
import {
  applyNodeGroups,
  getNodeScanState,
  clearNodeScanState,
  startNodeScan,
  type NodeProbe,
  type ProbeStatus,
  type RelayPool,
  type ScanSnapshot,
} from '@/services/cmds'
import { showNotice } from '@/services/notice-service'

import { resetAppliedGroupSort } from './nodecheck-sort'

type Tier = 'ok' | 'warn' | 'bad'

const statusTier = (status?: ProbeStatus): Tier => {
  switch (status) {
    case 'GOOGLE_OK':
    case 'GITHUB_OK':
      return 'ok'
    case 'HK_REDIRECT':
    case 'CN_REDIRECT':
    case 'CAPTCHA_OR_RATE_LIMIT':
    case 'BLOCKED':
    case 'CONSENT':
    case 'LOGIN':
    case 'JS_REQUIRED':
    case 'REGIONAL_DOMAIN':
    case 'UNEXPECTED_REDIRECT':
      return 'warn'
    default:
      return 'bad'
  }
}

const chipColor = (tier: Tier) =>
  tier === 'ok' ? 'success' : tier === 'warn' ? 'warning' : 'error'

const fmtMs = (value?: number | null) =>
  value === null || value === undefined ? '—' : `${Math.round(value)}ms`

const STORAGE_KEY = 'clash_verge_nodecheck_results'

type StoredResults = {
  savedAt?: number
  nodes: string[]
  probes: NodeProbe[] | Record<string, NodeProbe>
  relayPools?: RelayPool[]
  startedAt?: number
  profileUid?: string | null
}

const loadStoredResults = (): ScanSnapshot | null => {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as StoredResults
    const startedAt = parsed.startedAt ?? parsed.savedAt
    if (!startedAt || !Array.isArray(parsed.nodes) || !parsed.probes)
      return null
    return {
      startedAt,
      nodes: parsed.nodes,
      probes: Object.values(parsed.probes),
      relayPools: parsed.relayPools ?? [],
      profileUid: parsed.profileUid ?? null,
      running: false,
      phase: 'IDLE',
      error: null,
    }
  } catch (error) {
    console.error('读取上次检测结果失败', error)
    return null
  }
}

const OPTIONS_KEY = 'clash_verge_nodecheck_options'

type SortMode = 'latency' | 'speed'

type ScanOptions = {
  timeoutMs: number
  withExitIp: boolean
  speedEnabled: boolean
  speedLimitMb: number
  autoRelay: boolean
  stripSubscriptionGroups: boolean
  sortBy: SortMode
}

const VALID_SPEED_LIMITS_MB = [0.5, 1, 2, 5] as const

const DEFAULT_OPTIONS: ScanOptions = {
  timeoutMs: 8000,
  withExitIp: true,
  speedEnabled: false,
  speedLimitMb: 2,
  autoRelay: true,
  stripSubscriptionGroups: true,
  sortBy: 'latency',
}

const loadOptions = (): ScanOptions => {
  try {
    const raw = window.localStorage.getItem(OPTIONS_KEY)
    if (!raw) return DEFAULT_OPTIONS
    const parsed = JSON.parse(raw) as Partial<ScanOptions>
    const merged = { ...DEFAULT_OPTIONS, ...parsed }
    if (
      !VALID_SPEED_LIMITS_MB.includes(
        merged.speedLimitMb as (typeof VALID_SPEED_LIMITS_MB)[number],
      )
    ) {
      merged.speedLimitMb = DEFAULT_OPTIONS.speedLimitMb
    }
    return merged
  } catch (error) {
    console.error('读取检测选项失败', error)
    return DEFAULT_OPTIONS
  }
}

const NodeCheckPage = () => {
  const [snapshot, setSnapshot] = useState(loadStoredResults)
  const [options] = useState(loadOptions)
  const [filter, setFilter] = useState('')
  const [timeoutMs, setTimeoutMs] = useState(options.timeoutMs)
  const [withExitIp, setWithExitIp] = useState(options.withExitIp)
  const [speedEnabled, setSpeedEnabled] = useState(options.speedEnabled)
  const [speedLimitMb, setSpeedLimitMb] = useState(options.speedLimitMb)
  const [autoRelay, setAutoRelay] = useState(options.autoRelay)
  const [stripSubscriptionGroups, setStripSubscriptionGroups] = useState(
    options.stripSubscriptionGroups,
  )
  const [sortBy, setSortBy] = useState<SortMode>(options.sortBy)
  const [applying, setApplying] = useState(false)
  const [starting, setStarting] = useState(false)
  const [attached, setAttached] = useState(false)
  const running = snapshot?.running ?? false
  const requestRef = useRef(0)

  // Remember the controls: the chosen size / sort / switches should survive a page switch.
  useEffect(() => {
    const next: ScanOptions = {
      timeoutMs,
      withExitIp,
      speedEnabled,
      speedLimitMb,
      autoRelay,
      stripSubscriptionGroups,
      sortBy,
    }
    try {
      window.localStorage.setItem(OPTIONS_KEY, JSON.stringify(next))
    } catch (error) {
      console.error('保存检测选项失败', error)
    }
  }, [
    timeoutMs,
    withExitIp,
    speedEnabled,
    speedLimitMb,
    autoRelay,
    stripSubscriptionGroups,
    sortBy,
  ])

  const syncScan = useCallback(async () => {
    const id = ++requestRef.current
    const next = await getNodeScanState()
    if (id !== requestRef.current) return
    setAttached(true)
    if (!next.startedAt) return
    setSnapshot(next)
    try {
      if (next.running || next.error) {
        window.localStorage.removeItem(STORAGE_KEY)
      } else {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
      }
    } catch (error) {
      console.error('保存检测结果失败', error)
    }
  }, [])

  useEffect(() => {
    void syncScan().catch((error) =>
      showNotice.error('读取检测状态失败', error),
    )
    return () => {
      requestRef.current += 1
    }
  }, [syncScan])

  useEffect(() => {
    if (!running) return
    let timer: number
    let active = true
    const poll = async () => {
      try {
        await syncScan()
      } catch (error) {
        console.error('读取检测状态失败', error)
      }
      if (active) timer = window.setTimeout(poll, 1200)
    }
    timer = window.setTimeout(poll, 1200)
    return () => {
      active = false
      window.clearTimeout(timer)
      requestRef.current += 1
    }
  }, [running, syncScan])

  const { probes, visible, candidates } = useMemo(() => {
    const probes = Object.fromEntries(
      (snapshot?.probes ?? []).map((probe) => [probe.node, probe]),
    )
    const compare = (left: string, right: string) => {
      const a = probes[left]
      const b = probes[right]
      if (!a || !b)
        return Number(!!b) - Number(!!a) || left.localeCompare(right)
      if (a.candidate !== b.candidate) return a.candidate ? -1 : 1
      if (sortBy === 'speed') {
        const difference = (b.speed?.mbps ?? -1) - (a.speed?.mbps ?? -1)
        if (difference) return difference
      }
      return (
        (a.rankKeyMs ?? Number.MAX_SAFE_INTEGER) -
          (b.rankKeyMs ?? Number.MAX_SAFE_INTEGER) || left.localeCompare(right)
      )
    }
    const names = [...(snapshot?.nodes ?? [])].sort(compare)
    const keyword = filter.trim().toLowerCase()
    return {
      probes,
      visible: names.filter((node) => node.toLowerCase().includes(keyword)),
      candidates: names.filter((node) => probes[node]?.candidate),
    }
  }, [snapshot, filter, sortBy])

  const startScan = async () => {
    setStarting(true)
    try {
      await startNodeScan(
        timeoutMs,
        withExitIp,
        speedEnabled ? Math.round(speedLimitMb * 1024 * 1024) : null,
        autoRelay,
      )
      await syncScan()
    } catch (error) {
      showNotice.error('检测启动失败', error)
    } finally {
      setStarting(false)
    }
  }

  const clearResults = async () => {
    try {
      await clearNodeScanState()
      requestRef.current += 1
      setSnapshot(null)
      window.localStorage.removeItem(STORAGE_KEY)
    } catch (error) {
      showNotice.error('清空检测结果失败', error)
    }
  }

  const applyGroup = async () => {
    if (!snapshot?.profileUid || snapshot.error || running) return
    setApplying(true)
    try {
      const groups = await applyNodeGroups(
        snapshot.profileUid,
        candidates.map((node) => ({
          node,
          country: probes[node]?.exitIp?.country ?? null,
          relay: probes[node]?.relay
            ? {
                originalNode: probes[node].relay.originalNode,
                group: probes[node].relay.group,
              }
            : null,
        })),
        snapshot.relayPools ?? [],
        stripSubscriptionGroups,
      )
      resetAppliedGroupSort(
        snapshot.profileUid,
        groups.map((group) => group.name),
      )
      showNotice.success(
        '节点组已写入',
        groups.map((group) => `${group.name} ${group.members}`).join(' · '),
      )
    } catch (error) {
      showNotice.error('写入分组失败', error)
    } finally {
      setApplying(false)
    }
  }

  const total = snapshot?.nodes.length ?? 0
  const done = snapshot?.probes.length ?? 0
  return (
    <BasePage
      title="节点体检"
      header={
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Button
            size="small"
            variant="contained"
            startIcon={
              running || starting ? (
                <CircularProgress size={14} />
              ) : (
                <PlayArrowRounded />
              )
            }
            disabled={!attached || running || starting || applying}
            onClick={startScan}
          >
            开始检测
          </Button>
          <Button
            size="small"
            variant="outlined"
            color="success"
            startIcon={
              applying ? <CircularProgress size={14} /> : <SaveOutlined />
            }
            disabled={
              !attached ||
              applying ||
              starting ||
              running ||
              !snapshot?.profileUid ||
              !!snapshot.error ||
              done !== total
            }
            onClick={applyGroup}
          >
            应用分组（{candidates.length}）
          </Button>
        </Box>
      }
    >
      <Box
        sx={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 2,
          alignItems: 'center',
          pb: 1,
        }}
      >
        <TextField
          size="small"
          placeholder="按名称筛选节点"
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
          slotProps={{
            input: {
              startAdornment: (
                <SearchRounded fontSize="small" sx={{ mr: 0.5 }} />
              ),
            },
          }}
          sx={{ minWidth: 220 }}
        />
        <TextField
          size="small"
          select
          label="单次超时"
          value={timeoutMs}
          onChange={(event) => setTimeoutMs(Number(event.target.value))}
          sx={{ width: 120 }}
        >
          <MenuItem value={5000}>5 秒</MenuItem>
          <MenuItem value={8000}>8 秒</MenuItem>
          <MenuItem value={12000}>12 秒</MenuItem>
        </TextField>
        <FormControlLabel
          control={
            <Switch
              checked={withExitIp}
              onChange={(event) => setWithExitIp(event.target.checked)}
            />
          }
          label="查询出口 IP"
        />
        <FormControlLabel
          control={
            <Switch
              checked={speedEnabled}
              onChange={(event) => setSpeedEnabled(event.target.checked)}
            />
          }
          label="下载测速"
        />
        <FormControlLabel
          control={
            <Switch
              checked={autoRelay}
              onChange={(event) => setAutoRelay(event.target.checked)}
            />
          }
          label="自动中转抢救"
        />
        <FormControlLabel
          control={
            <Switch
              checked={stripSubscriptionGroups}
              onChange={(event) =>
                setStripSubscriptionGroups(event.target.checked)
              }
            />
          }
          label="覆写订阅自带分组"
        />
        <TextField
          size="small"
          select
          label="测速大小"
          value={speedLimitMb}
          onChange={(event) => setSpeedLimitMb(Number(event.target.value))}
          disabled={!speedEnabled}
          sx={{ width: 120 }}
        >
          <MenuItem value={0.5}>0.5 MB</MenuItem>
          <MenuItem value={1}>1 MB</MenuItem>
          <MenuItem value={2}>2 MB</MenuItem>
          <MenuItem value={5}>5 MB</MenuItem>
        </TextField>
        <TextField
          size="small"
          select
          label="排序"
          value={sortBy}
          onChange={(event) =>
            setSortBy(event.target.value as 'latency' | 'speed')
          }
          sx={{ width: 120 }}
        >
          <MenuItem value="latency">按延迟</MenuItem>
          <MenuItem value="speed">按网速</MenuItem>
        </TextField>
        <Typography variant="body2" color="text.secondary">
          节点 {total} 个 · 候选 {candidates.length} 个
          {snapshot?.startedAt
            ? ` · 上次检测 ${new Date(snapshot.startedAt).toLocaleString()}`
            : ''}
        </Typography>
        <Button
          size="small"
          onClick={clearResults}
          disabled={!attached || running || starting || applying || !snapshot}
        >
          清空结果
        </Button>
      </Box>

      {running && (
        <Box sx={{ pb: 1 }}>
          <LinearProgress
            variant={total ? 'determinate' : 'indeterminate'}
            value={total ? (done / total) * 100 : 0}
          />
          <Typography variant="caption" color="text.secondary">
            {snapshot?.phase === 'RELAY_RESCUE'
              ? `直连检测完成，正在自动中转抢救不可达节点（${done}/${total}）…`
              : `${done}/${total} 已完成 · 可切到其他页面继续检测`}
          </Typography>
        </Box>
      )}

      {snapshot?.error && (
        <Typography color="error" variant="body2" sx={{ pb: 1 }}>
          检测中断 · {snapshot.error}
        </Typography>
      )}
      <Divider sx={{ mb: 1 }} />

      <Box sx={{ overflowY: 'auto', flex: 1, pr: 0.5 }}>
        {!visible.length && (
          <Box sx={{ py: 6, textAlign: 'center', color: 'text.secondary' }}>
            <Typography variant="body2">
              {total
                ? '没有找到匹配节点'
                : '开始检测会读取当前订阅的全部节点。'}
            </Typography>
          </Box>
        )}

        {visible.map((node) => {
          const probe = probes[node]
          const googleTier = statusTier(probe?.google?.status)
          const githubTier = statusTier(probe?.github?.status)
          return (
            <Accordion
              key={node}
              disableGutters
              square
              sx={{
                '&:before': { display: 'none' },
                background: 'transparent',
              }}
            >
              <AccordionSummary expandIcon={<ExpandMore />}>
                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 1,
                    width: '100%',
                    pr: 1,
                    minWidth: 0,
                  }}
                >
                  <Tooltip title={probe?.candidate ? '符合推荐条件' : ''}>
                    <Box
                      sx={{ display: 'flex', alignItems: 'center', width: 18 }}
                    >
                      {!probe && (
                        <HelpOutlined fontSize="small" color="disabled" />
                      )}
                      {probe?.candidate && (
                        <CheckCircleOutlined fontSize="small" color="success" />
                      )}
                      {probe && !probe.candidate && (
                        <ErrorOutlined fontSize="small" color="disabled" />
                      )}
                    </Box>
                  </Tooltip>
                  <Typography
                    variant="body2"
                    sx={{
                      flex: 1,
                      minWidth: 0,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      fontWeight: probe?.candidate ? 600 : 400,
                    }}
                  >
                    {node}
                  </Typography>
                  {probe?.relay && (
                    <Chip
                      size="small"
                      variant="outlined"
                      color="secondary"
                      label={`中转 · ${probe.relay.via}`}
                    />
                  )}
                  {probe?.google && (
                    <Chip
                      size="small"
                      variant="outlined"
                      color={chipColor(googleTier)}
                      label={`G ${probe.google.reason}`}
                    />
                  )}
                  {probe?.github && (
                    <Chip
                      size="small"
                      variant="outlined"
                      color={chipColor(githubTier)}
                      label={`GH ${probe.github.reason}`}
                    />
                  )}
                  {probe?.exitIp?.country && (
                    <Chip size="small" label={probe.exitIp.country} />
                  )}
                  {probe?.speed && (
                    <Chip
                      size="small"
                      variant="outlined"
                      color="info"
                      label={`${(probe.speed.mbps ?? 0).toFixed(1)} MB/s`}
                    />
                  )}
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ width: 64, textAlign: 'right' }}
                  >
                    {fmtMs(probe?.google?.headerMs)}
                  </Typography>
                </Box>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
                {!probe && (
                  <Typography variant="caption" color="text.secondary">
                    尚未检测
                  </Typography>
                )}
                {probe && (
                  <Box sx={{ display: 'grid', gap: 0.75 }}>
                    {(
                      [
                        ['Google', probe.google],
                        ['GitHub', probe.github],
                      ] as const
                    ).map(([label, outcome]) =>
                      outcome ? (
                        <Box key={label} sx={{ display: 'grid', gap: 0.25 }}>
                          <Typography variant="caption" color="text.secondary">
                            {label}：HTTP {outcome.httpCode ?? '—'} · 响应头{' '}
                            {fmtMs(outcome.headerMs)} · 用时{' '}
                            {fmtMs(outcome.totalMs)} · 样本{' '}
                            {outcome.sampleBytes}B
                            {outcome.observedHkDomain
                              ? ' · 曾出现香港域名'
                              : ''}
                            {outcome.observedCnDomain
                              ? ' · 曾出现中国域名'
                              : ''}
                          </Typography>
                          {outcome.chain.map((hop) => (
                            <Typography
                              key={`${label}-${hop.url}-${hop.httpCode}`}
                              variant="caption"
                              sx={{
                                fontFamily: 'monospace',
                                wordBreak: 'break-all',
                              }}
                            >
                              {hop.httpCode} {hop.url}
                              {hop.location ? ` → ${hop.location}` : ''}
                            </Typography>
                          ))}
                          {outcome.error && (
                            <Typography variant="caption" color="error">
                              {outcome.error}
                            </Typography>
                          )}
                        </Box>
                      ) : null,
                    )}
                    {probe.speed && (
                      <Typography variant="caption" color="text.secondary">
                        下载测速：{(probe.speed.mbps ?? 0).toFixed(2)} MB/s ·
                        采样 {(probe.speed.bytes / (1024 * 1024)).toFixed(1)} MB
                        · 用时 {fmtMs(probe.speed.elapsedMs)} · 首字节{' '}
                        {fmtMs(probe.speed.firstByteMs)}
                        {probe.speed.error ? ` · ${probe.speed.error}` : ''}
                      </Typography>
                    )}
                    {probe.relay && (
                      <Typography variant="caption" color="secondary">
                        中转抢救：原节点 {probe.relay.originalNode} · 首选前置{' '}
                        {probe.relay.via} · 故障转移组 {probe.relay.group}
                        {(() => {
                          const pool = snapshot?.relayPools?.find(
                            (item) => item.group === probe.relay?.group,
                          )
                          return pool?.relays.length
                            ? `（备选池：${pool.relays.join(' → ')}）`
                            : ''
                        })()}
                      </Typography>
                    )}
                    <Typography variant="caption" color="text.secondary">
                      出口 IP：{probe.exitIp?.ip ?? '未查询'} · 地区{' '}
                      {probe.exitIp?.country ?? '未知'} · ASN{' '}
                      {probe.exitIp?.asn ?? '未知'} · {probe.exitIp?.org ?? ''}
                    </Typography>
                    {probe.exitIp?.error && (
                      <Typography variant="caption" color="error">
                        IP 查询：{probe.exitIp.error}
                      </Typography>
                    )}
                  </Box>
                )}
              </AccordionDetails>
            </Accordion>
          )
        })}
      </Box>
    </BasePage>
  )
}

export default NodeCheckPage
