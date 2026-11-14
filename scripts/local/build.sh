#!/usr/bin/env bash
# Build the fork-local Clash Verge Rev.
#
# Differences from `pnpm build`:
#   * keeps the official updater feed out of the build (see tauri.local.conf.json),
#     so an upstream release can never silently replace this build;
#   * puts the Rust toolchain on PATH for scripts/prebuild.mjs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"

if [ ! -d node_modules ]; then
  pnpm install --frozen-lockfile
fi

node scripts/prebuild.mjs
pnpm tauri build --config src-tauri/tauri.local.conf.json "$@"

echo
echo "bundle: $ROOT/target/release/bundle/macos/Clash Verge.app"
