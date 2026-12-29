use super::{CmdResult, StringifyErr as _};
use crate::feat;

#[tauri::command]
#[specta::specta]
pub async fn start_node_scan(
    timeout_ms: u64,
    with_exit_ip: bool,
    speed_limit_bytes: Option<u64>,
    auto_relay: bool,
) -> CmdResult {
    feat::start_scan(timeout_ms, with_exit_ip, speed_limit_bytes, auto_relay)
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
pub fn clear_node_scan_state() -> CmdResult {
    feat::clear_scan().stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn apply_node_groups(
    profile_uid: std::string::String,
    nodes: Vec<feat::VettedNode>,
    relay_pools: Vec<feat::RelayPool>,
    strip_subscription_groups: bool,
) -> CmdResult<Vec<feat::GroupSummary>> {
    feat::apply_groups(profile_uid, nodes, relay_pools, strip_subscription_groups)
        .await
        .stringify_err()
}
