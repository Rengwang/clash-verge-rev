import {
  CheckCircleOutlined,
  ErrorOutlined,
  ExpandMore,
  HelpOutlined,
  PlayArrowRounded,
  SaveOutlined,
  ScienceOutlined,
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
  getNodecheckNodes,
  startNodeScan,
  type NodeProbe,
  type ProbeStatus,
} from '@/services/cmds'
import { showNotice } from '@/services/notice-service'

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
  savedAt: number
  nodes: string[]
  probes: Record<string, NodeProbe>
}

const loadStoredResults = (): StoredResults | null => {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as StoredResults
    if (!parsed?.savedAt || !Array.isArray(parsed.nodes) || !parsed.probes) {
      return null
    }
    return parsed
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
  sortBy: SortMode
}

const DEFAULT_OPTIONS: ScanOptions = {
  timeoutMs: 8000,
  withExitIp: true,
  speedEnabled: true,
  speedLimitMb: 10,
  sortBy: 'latency',
}

const loadOptions = (): ScanOptions => {
  try {
    const raw = window.localStorage.getItem(OPTIONS_KEY)
    if (!raw) return DEFAULT_OPTIONS
    const parsed = JSON.parse(raw) as Partial<ScanOptions>
    return { ...DEFAULT_OPTIONS, ...parsed }
  } catch (error) {
    console.error('读取检测选项失败', error)
    return DEFAULT_OPTIONS
  }
}

const NodeCheckPage = () => {
  const [initial] = useState(loadStoredResults)
  const [options] = useState(loadOptions)
  const [nodes, setNodes] = useState<string[]>(() => initial?.nodes ?? [])
  const [probes, setProbes] = useState<Record<string, NodeProbe>>(
    () => initial?.probes ?? {},
  )
  const [savedAt, setSavedAt] = useState<number | null>(
    () => initial?.savedAt ?? null,
  )
  const [running, setRunning] = useState(false)
  const [done, setDone] = useState(0)
  const [total, setTotal] = useState(0)
  const [filter, setFilter] = useState('')
  const [timeoutMs, setTimeoutMs] = useState(options.timeoutMs)
  const [withExitIp, setWithExitIp] = useState(options.withExitIp)
  const [speedEnabled, setSpeedEnabled] = useState(options.speedEnabled)
  const [speedLimitMb, setSpeedLimitMb] = useState(options.speedLimitMb)
  const [sortBy, setSortBy] = useState<SortMode>(options.sortBy)
  const [applying, setApplying] = useState(false)
  const [loading, setLoading] = useState(false)

  // Remember the controls: the chosen size / sort / switches should survive a page switch.
  useEffect(() => {
    const next: ScanOptions = {
      timeoutMs,
      withExitIp,
      speedEnabled,
      speedLimitMb,
      sortBy,
    }
    try {
      window.localStorage.setItem(OPTIONS_KEY, JSON.stringify(next))
    } catch (error) {
      console.error('保存检测选项失败', error)
    }
  }, [timeoutMs, withExitIp, speedEnabled, speedLimitMb, sortBy])

  // Keep the last report until the next scan starts, so leaving the page loses nothing.
  useEffect(() => {
    if (!Object.keys(probes).length) return
    const timer = window.setTimeout(() => {
      const stamp = Date.now()
      try {
        window.localStorage.setItem(
          STORAGE_KEY,
          JSON.stringify({ savedAt: stamp, nodes, probes }),
        )
        setSavedAt(stamp)
      } catch (error) {
        console.error('保存检测结果失败', error)
      }
    }, 600)
    return () => window.clearTimeout(timer)
  }, [probes, nodes])

  const clearResults = () => {
    setProbes({})
    setSavedAt(null)
    try {
      window.localStorage.removeItem(STORAGE_KEY)
    } catch (error) {
      console.error('清空检测结果失败', error)
    }
  }

  const fetchNodes = async (): Promise<string[]> => {
    setLoading(true)
    try {
      const list = await getNodecheckNodes()
      setNodes(list)
      return list
    } finally {
      setLoading(false)
    }
  }

  // The page opens ready to scan: nodes are fetched once on mount unless a report restored them.
  const bootstrappedRef = useRef(false)
  useEffect(() => {
    if (bootstrappedRef.current) return
    bootstrappedRef.current = true
    if (Object.keys(probes).length) return
    getNodecheckNodes()
      .then((list) => setNodes(list))
      .catch((error) => console.error('预读节点失败', error))
  }, [probes])

  // Attach to the backend scan: it keeps running while this page is unmounted.
  const sawRunningRef = useRef(false)
  const syncScan = useCallback(async () => {
    try {
      const snapshot = await getNodeScanState()
      if (snapshot.probes.length) {
        setProbes(
          Object.fromEntries(
            snapshot.probes.map((probe) => [probe.node, probe]),
          ),
        )
        setSavedAt(snapshot.startedAt || null)
        setDone(snapshot.done)
        setTotal(snapshot.total)
      }
      setRunning(snapshot.running)
      if (snapshot.running) {
        sawRunningRef.current = true
        return
      }
      if (sawRunningRef.current) {
        sawRunningRef.current = false
        if (snapshot.error) {
          showNotice.error('检测中断', snapshot.error)
        } else {
          showNotice.success('检测完成')
        }
      }
    } catch (error) {
      console.error('读取检测状态失败', error)
    }
  }, [])

  useEffect(() => {
    void syncScan()
  }, [syncScan])

  // Poll while the backend reports a running scan; it survives page switches.
  useEffect(() => {
    if (!running) return
    const timer = window.setInterval(() => {
      void syncScan()
    }, 1500)
    return () => window.clearInterval(timer)
  }, [running, syncScan])

  const visible = useMemo(() => {
    const keyword = filter.trim().toLowerCase()
    const matches = keyword
      ? nodes.filter((node) => node.toLowerCase().includes(keyword))
      : nodes
    const known = matches.filter((node) => probes[node])
    known.sort((left, right) => {
      const a = probes[left]
      const b = probes[right]
      if (a.candidate !== b.candidate) return a.candidate ? -1 : 1
      if (a.candidate && sortBy === 'speed') {
        const delta = (b.speed?.mbps ?? -1) - (a.speed?.mbps ?? -1)
        if (delta !== 0) return delta
      }
      const keyA = a.rankKeyMs ?? Number.MAX_SAFE_INTEGER
      const keyB = b.rankKeyMs ?? Number.MAX_SAFE_INTEGER
      if (keyA !== keyB) return keyA - keyB
      return left.localeCompare(right)
    })
    const pending = matches.filter((node) => !probes[node])
    return [...known, ...pending]
  }, [nodes, probes, filter, sortBy])

  const candidates = useMemo(() => {
    const list = Object.values(probes).filter((probe) => probe.candidate)
    list.sort((a, b) => {
      if (sortBy === 'speed') {
        const delta = (b.speed?.mbps ?? -1) - (a.speed?.mbps ?? -1)
        if (delta !== 0) return delta
      }
      return (
        (a.rankKeyMs ?? Number.MAX_SAFE_INTEGER) -
        (b.rankKeyMs ?? Number.MAX_SAFE_INTEGER)
      )
    })
    return list.map((probe) => probe.node)
  }, [probes, sortBy])

  const startScan = async () => {
    let list = nodes
    if (!list.length) {
      try {
        list = await fetchNodes()
      } catch (error: any) {
        showNotice.error('读取节点失败', error)
        return
      }
    }
    const targets = filter.trim()
      ? list.filter((node) =>
          node.toLowerCase().includes(filter.trim().toLowerCase()),
        )
      : list
    if (!targets.length) {
      showNotice.error('当前筛选没有节点')
      return
    }

    setProbes({})
    setSavedAt(null)
    try {
      window.localStorage.removeItem(STORAGE_KEY)
    } catch (error) {
      console.error('清空检测结果失败', error)
    }
    setDone(0)
    setTotal(targets.length)

    try {
      const speedLimitBytes = speedEnabled ? speedLimitMb * 1024 * 1024 : null
      await startNodeScan(targets, timeoutMs, withExitIp, speedLimitBytes)
      setRunning(true)
    } catch (error: any) {
      showNotice.error('检测启动失败', error)
    }
  }

  const applyGroup = async () => {
    if (!candidates.length) {
      showNotice.error('没有通过检测的节点，保留现有分组')
      return
    }
    setApplying(true)
    try {
      const outcome = await applyNodeGroups(
        candidates.map((node) => ({
          node,
          country: probes[node]?.exitIp?.country ?? null,
        })),
      )
      const summary = outcome.groups
        .filter((group) => group.members > 0 || group.name === '⚡ 全部节点')
        .map((group) =>
          group.name === '⚡ 全部节点'
            ? group.name
            : `${group.name} ${group.members}`,
        )
        .join(' · ')
      if (outcome.persisted) {
        showNotice.success('节点组已写入', summary)
      } else {
        showNotice.warning('只写入了本次运行', outcome.note ?? summary)
      }
    } catch (error: any) {
      showNotice.error('写入分组失败', error)
    } finally {
      setApplying(false)
    }
  }

  return (
    <BasePage
      title="节点体检"
      header={
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Button
            size="small"
            variant="contained"
            startIcon={
              running || loading ? (
                <CircularProgress size={14} />
              ) : (
                <PlayArrowRounded />
              )
            }
            disabled={running}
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
            disabled={applying || running || !candidates.length}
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
        <TextField
          size="small"
          select
          label="测速大小"
          value={speedLimitMb}
          onChange={(event) => setSpeedLimitMb(Number(event.target.value))}
          disabled={!speedEnabled}
          sx={{ width: 120 }}
        >
          <MenuItem value={5}>5 MB</MenuItem>
          <MenuItem value={10}>10 MB</MenuItem>
          <MenuItem value={20}>20 MB</MenuItem>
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
          节点 {nodes.length} 个 · 候选 {candidates.length} 个
          {savedAt ? ` · 上次检测 ${new Date(savedAt).toLocaleString()}` : ''}
        </Typography>
        <Button
          size="small"
          startIcon={<ScienceOutlined />}
          onClick={() => {
            fetchNodes()
              .then((list) =>
                showNotice.success(`已刷新 ${list.length} 个节点`),
              )
              .catch((error: any) => showNotice.error('读取节点失败', error))
          }}
          disabled={running || loading}
        >
          刷新节点
        </Button>
        <Button
          size="small"
          onClick={clearResults}
          disabled={running || !Object.keys(probes).length}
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
            {done}/{total} 已完成；检测期间会临时增加回环入口，结束后自动恢复
          </Typography>
        </Box>
      )}

      <Divider sx={{ mb: 1 }} />

      <Box sx={{ overflowY: 'auto', flex: 1, pr: 0.5 }}>
        {!visible.length && (
          <Box sx={{ py: 6, textAlign: 'center', color: 'text.secondary' }}>
            <Typography variant="body2">
              点「开始检测」会自动读取当前订阅节点。上次结果会保留，
              直到你重新检测或点「清空结果」。
            </Typography>
            <Typography variant="caption">
              判定标准：Google 不跳香港域名 + GitHub 正常 + 非香港出口；
              候选节点可选下载测速，排序支持按延迟或按网速。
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
