use super::{CmdResult, StringifyErr as _};
use crate::feat;

#[tauri::command]
#[specta::specta]
pub async fn get_nodecheck_nodes() -> CmdResult<Vec<std::string::String>> {
    feat::list_nodes().await.stringify_err()
}

/// Start a backend-owned scan. The page may leave and re-attach at any time.
#[tauri::command]
#[specta::specta]
pub async fn start_node_scan(
    nodes: Vec<std::string::String>,
    timeout_ms: u64,
    with_exit_ip: bool,
    speed_limit_bytes: Option<u64>,
) -> CmdResult {
    feat::start_scan(nodes, timeout_ms, with_exit_ip, speed_limit_bytes)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_node_scan_state() -> feat::ScanSnapshot {
    feat::scan_snapshot()
}

#[tauri::command]
#[specta::specta]
pub async fn apply_node_groups(nodes: Vec<feat::VettedNode>) -> CmdResult<feat::ApplyOutcome> {
    feat::apply_groups(nodes).await.stringify_err()
}
