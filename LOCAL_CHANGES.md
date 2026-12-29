# LOCAL_CHANGES — 本 fork 相对上游的改动

只记录「碰了哪些上游文件」，用于每次跟进上游版本时逐条核对。

## 功能：节点体检（Node Check）

对当前订阅的有效节点逐一检测 Google、GitHub、出口地区、延迟及可选的下载速度。
Google 跳转到 `google.com.hk` 会单独记录，仅香港节点可接受该跳转。
带测速时仅对传输层可达的节点采样，采样量可选 0.5/1/2/5 MB（默认关闭测速、2 MB 轻采样）。

手动「应用分组」按当前排序写入地区组。组顺序为纯净、Google、美国、台湾、新加坡、
日本、香港、多国、俄罗斯、Claude、全部节点。纯净直接保存体检当前排序下通过的节点。
Google 引用美国、台湾、新加坡、日本、香港及多国；Claude 仅引用美国、台湾、新加坡、日本及多国。全部节点随订阅更新，并过滤订阅信息条目。所有专用组都是手选组。

## 新增文件（上游不存在，rebase 不会冲突）

| 文件 | 作用 |
|---|---|
| `crates/clash-verge-nodecheck/` | 探测与判定逻辑（reqwest + rustls，手动跟随跳转，32 KiB 采样） |
| `src-tauri/src/cmd/nodecheck.rs` | 启动检测、查询或清空报告、写入分组 |
| `src-tauri/src/feat/nodecheck.rs` | 地区分组、旧分组迁移及分组扩展写入 |
| `src-tauri/src/feat/nodecheck/google.rs` | Google 服务分流规则，在订阅脚本执行后加入运行配置 |
| `src-tauri/src/feat/nodecheck/relay.rs` | 分区加权自动中转评分、5 节点高可用 `fallback` 池及运行时 `[中转]` 克隆叠加 |
| `src-tauri/src/feat/nodecheck/scan.rs` | 独立 Mihomo 进程、回环测试入口、二阶段自动中转抢救及后台扫描状态 |
| `src/pages/nodecheck.tsx` | 「节点体检」页面 |
| `src/pages/nodecheck-sort.ts` | 应用体检分组时重置对应代理组的面板排序状态 |
| `src/pages/nodecheck-sort.test.ts` | 排序重置逻辑单元测试 |
| `src-tauri/tauri.local.conf.json` | 构建期覆盖：关闭 updater 产物、把更新地址指向本 fork |
| `scripts/local/build.sh` | 带覆盖配置的本地构建脚本 |
| `.github/workflows/build-windows-local.yml` | 手动触发的云端 Windows 安装包构建工作流 |
| `LOCAL_CHANGES.md` | 本文件 |

## 修改的上游文件（冲突面，每处 1–4 行）

| 文件 | 改动 |
|---|---|
| `Cargo.toml` | workspace `members` / `workspace.dependencies` 各加 1 行 |
| `src-tauri/Cargo.toml` | 加入体检依赖并固定本地构建的服务 IPC 版本 |
| `src-tauri/src/feat/mod.rs` | `mod nodecheck;` + `pub use nodecheck::*;` |
| `src-tauri/src/cmd/mod.rs` | `pub mod nodecheck;` + `pub use nodecheck::*;` |
| `src-tauri/src/ipc.rs` | `collect_commands!` 注册体检命令 |
| `src/pages/_navigation-meta.ts` | 将 `nodecheck` 放在订阅下方 |
| `src/pages/_navigation.tsx` | 加图标与页面引用 |
| `src/services/cmds.ts` | 封装体检命令 |
| `crates/clash-verge-config-render/src/lib.rs` | 导出 `cleanup_proxy_groups` 为 `pub fn` 供体检叠加复用 |
| `src-tauri/src/enhance/mod.rs` | `render_runtime_config` 在渲染/链式代理/Tailscale 之后合成体检组，并重导出 `cleanup_proxy_groups` |
| `src-tauri/src/cmd/save_profile.rs` | 复用扩展编辑的校验、回滚和运行配置应用流程 |

`src/services/bindings.ts` 与 `src/types/generated/i18n-*.ts` 都是生成文件：
冲突时**不要手工合并**，直接 `node scripts/contract/generate.mjs && pnpm i18n:types` 重新生成即可。

## 跟进上游

```bash
git fetch upstream --tags
git checkout nodecheck
git rebase v2.6.x          # 或 git merge upstream/dev；提交拆细更易 rebase
pnpm install
bash scripts/local/build.sh
```

`git config rerere.enabled true` 已开启，重复冲突会复用上次解法。

## 运行说明

- 扫描在独立的 Mihomo 进程运行，切换标签页或刷新订阅不影响扫描。切换订阅后，
  回到原订阅才能写入旧报告。
- 开启「自动中转抢救」时，第一阶段始终只测原始直连节点（先剥离历史 `[中转]` 克隆），
  若原节点恢复直连则不再产生中转克隆；对超时/网络/TLS 失败的节点，允许 GitHub 正常返回 200 且 Google 链路通畅
  （仅因出口 IP/地区被拒，如人机验证/403/香港跳转等）的节点参与中转候选池（排除双端被拒及传输/TLS/5xx/跳 CN 异常节点）。
  选池综合目标大区亲和度、延迟、速度档位（新增 30 Mbps 高速档）、协议抗封锁加权（裸 `ss` +120ms 惩罚，
  优先 Reality/TLS）及不同服务器 IP 多样性选出最多 5 个节点组成 `fallback` 故障转移池。
  第一阶段限并发 4（槽位间隔 80ms），且不可达节点跳过出口 IP 查询与测速以降低突发连接；
  第二阶段采用双跳超时（`直连超时 * 2`，限 `10s–20s`）、并发 2（槽位间隔 250ms）、测速上限 1 MB，
  依次遍历最多 5 个池中跳板（熔断档不占用最多 2 个有效扫描档的预算），并对无任何可达落地的跳板自动熔断（3 个不同服务器或 4 次传输失败）；
  抢救结束后全局剔除所有已熔断跳板并对其做轻量直连复核，若复核已断连则移出候选避免排到首位置顶导致断网，
  同时输出每档抢救统计日志；关闭测速时仅对采样 >= 8 KiB 的响应计入半数响应体耗时，避免短拦截页误抢高分；
  验证通过后以 `<原节点> [中转]` 加入候选并写入 `nodecheck-relays.json`。
- 分组结果保存在当前订阅的「分组」扩展。应用时保留无关扩展条目，订阅刷新不会写回检测名单。
  当订阅移除已通过的节点时，运行中的组只显示仍可用的节点。体检页面提供「覆写订阅自带分组」开关（默认开启）：
  开启并应用分组后，订阅自带的策略组（如 `TikTok`、`Netflix`、`Microsoft`、`Telegram` 等）会在运行配置中被自动移除，
  仅保留体检组、中转组、`Linux.do` 及扩展中显式保存的自定义组，并将原规则中指向已移除分组的目标重写：
  若被移除分组的首项（或沿首项链路可达）为 `DIRECT`/`REJECT` 等内置策略则保留该内置策略（如 `BiliBili` → `DIRECT`），
  其余兜底重写到 `🌟 纯净节点`；
  关闭该开关则保留订阅自带分组及原有规则指向。
- 地区组或 Google 组与节点同名时，运行配置给该组加「体检」后缀，保留原始节点名和已保存的候选名单。
- Google 分流使用现有 GeoSite 数据，补充 Antigravity 更新服务和 Google 专用地址。
  规则放在 Claude 专用规则之后、订阅通用规则之前。
- 空地区组使用 Mihomo 的 REJECT 兜底。纯净和 Claude 仍保留完整的五个地区组。
- 本地构建固定服务 IPC 2.7.7，与这台 Mac 上现有守护进程匹配。
- 本地构建关闭官方 updater 产物，更新地址配置在 `tauri.local.conf.json`。
  macOS 应用包用于本机安装，采用临时签名。`scripts/local/build.sh` 会在每次编译前自动将上一版产物备份到
  `../rollback/previous-build/`，防止新产物异常时无法回退。
