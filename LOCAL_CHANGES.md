# LOCAL_CHANGES — 本 fork 相对上游的改动

只记录「碰了哪些上游文件」，用于每次跟进上游版本时逐条核对。

## 功能：节点体检（Node Check）

逐节点检测 Google / GitHub 可达性、跳转地区与出口 IP，并把同时通过的节点写成
`🌟 纯净节点` 选择组，插到 `Google` 组首位。

判定与 `check_google_nodes.py` 一致：
`Google 不跳香港域名` + `GitHub 正常响应` + `非香港出口` → 候选。

排序可按延迟（Google 响应头耗时）或按网速（候选节点下载实测 MB/s，5/10/20 MB 可选，
默认 10 MB，Cloudflare 优先、Cachefly 兜底）。测速只对候选节点执行，避免浪费流量。

## 新增文件（上游不存在，rebase 不会冲突）

| 文件 | 作用 |
|---|---|
| `crates/clash-verge-nodecheck/` | 探测与判定逻辑（reqwest + rustls，手动跟随跳转，32 KiB 采样） |
| `src-tauri/src/cmd/nodecheck.rs` | 三个命令：`get_nodecheck_nodes` / `scan_node_health` / `apply_pure_group` |
| `src-tauri/src/feat/nodecheck.rs` | 注入回环 listener → 重载内核 → 并发探测 → 还原配置与选择 |
| `src/pages/nodecheck.tsx` | 「节点体检」页面 |
| `src-tauri/tauri.local.conf.json` | 构建期覆盖：关闭 updater 产物、把更新地址指向本 fork |
| `scripts/local/build.sh` | 带覆盖配置的本地构建脚本 |
| `LOCAL_CHANGES.md` | 本文件 |

## 修改的上游文件（冲突面，每处 1–4 行）

| 文件 | 改动 |
|---|---|
| `Cargo.toml` | workspace `members` / `workspace.dependencies` 各加 1 行 |
| `src-tauri/Cargo.toml` | 依赖加 1 行 |
| `src-tauri/src/feat/mod.rs` | `mod nodecheck;` + `pub use nodecheck::*;` |
| `src-tauri/src/cmd/mod.rs` | `pub mod nodecheck;` + `pub use nodecheck::*;` |
| `src-tauri/src/ipc.rs` | `collect_commands!` 加 3 个命令 |
| `src/pages/_navigation-meta.ts` | 加 `nodecheck` 导航项（label 直接用中文，避开 14 个语言包） |
| `src/pages/_navigation.tsx` | 加图标与页面引用 |
| `src/services/cmds.ts` | 追加 3 个封装（lint 只允许此文件引用生成的 commands） |

`src/services/bindings.ts` 与 `src/types/generated/i18n-*.ts` 都是生成文件：
冲突时**不要手工合并**，直接 `pnpm gen:contract && pnpm i18n:types` 重新生成即可。

## 跟进上游

```bash
git fetch upstream --tags
git checkout nodecheck
git rebase v2.6.x          # 或 git merge upstream/dev；提交拆细更易 rebase
pnpm install
bash scripts/local/build.sh
```

`git config rerere.enabled true` 已开启，重复冲突会复用上次解法。

## 已知限制

1. **分组持久化依赖「分组」扩展**：当前订阅必须已绑定分组扩展（订阅 → 编辑 → 分组）。
   未绑定时分组只在本次运行生效，页面会明确提示。
   另需移除旧脚本扩展里自建的 `🌟 纯净节点`（它会覆盖本功能写入的顺序），
   本机已移除 `sbt2vgWU9FLP.js` 的 `google-node-checker` 段并备份为 `*.bak-before-nodecheck-*`。
2. **检测期间会重载内核一次**：现有连接会瞬断（与脚本行为一致），结束后自动还原配置与各选择组。
   分组持久化写入的是**「分组」扩展**（`option.groups`，`prepend`/`delete` 语义），不是 Merge：
   Merge 只做深合并，`prepend` 键会被忽略。
3. **自动更新已断开**：`tauri.local.conf.json` 把 endpoint 指向本 fork。若将来要自建更新，
   需 `pnpm tauri signer generate` 生成自己的密钥，替换 `pubkey` 并发布 `update.json`。
4. **未公证**：本机构建是 ad-hoc 签名，自用可行，外发会被 Gatekeeper 拦。
5. 许可：上游与本 fork 均为 GPL-3.0，对外分发需一并开源。
