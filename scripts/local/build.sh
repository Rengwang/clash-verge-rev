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

# Upstream requires pnpm 12.x; shim it via npx when the global pnpm is older.
PNPM_MAJOR="$(pnpm --version 2>/dev/null | cut -d. -f1 || echo 0)"
if [ "${PNPM_MAJOR:-0}" -lt 12 ]; then
  SHIM_DIR="$(mktemp -d)"
  trap 'rm -rf "$SHIM_DIR"' EXIT
  cat >"$SHIM_DIR/pnpm" <<'EOF'
#!/usr/bin/env bash
exec npx -y pnpm@12.31.0 "$@"
EOF
  chmod +x "$SHIM_DIR/pnpm"
  export PATH="$SHIM_DIR:$PATH"
fi

if [ ! -d node_modules ]; then
  pnpm install --frozen-lockfile
fi

node scripts/build/prebuild.mjs
pnpm tauri build --config src-tauri/tauri.local.conf.json "$@"

echo
echo "bundle: $ROOT/target/release/bundle/macos/Clash Verge.app"
