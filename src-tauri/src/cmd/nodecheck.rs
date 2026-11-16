use super::{CmdResult, StringifyErr as _};
use crate::feat;
use clash_verge_nodecheck::NodeProbe;
use tauri::ipc::Channel;

#[tauri::command]
#[specta::specta]
pub async fn get_nodecheck_nodes() -> CmdResult<Vec<std::string::String>> {
    feat::list_nodes().await.stringify_err()
}

/// Probe the requested nodes, streaming every finished node through `on_complete`.
#[tauri::command]
#[specta::specta]
pub async fn scan_node_health(
    nodes: Vec<std::string::String>,
    timeout_ms: u64,
    with_exit_ip: bool,
    speed_limit_bytes: Option<u64>,
    on_complete: Channel<NodeProbe>,
) -> CmdResult<Vec<NodeProbe>> {
    feat::scan(nodes, timeout_ms, with_exit_ip, speed_limit_bytes, move |probe| {
        let _ = on_complete.send(probe.clone());
    })
    .await
    .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn apply_pure_group(nodes: Vec<std::string::String>) -> CmdResult<feat::ApplyOutcome> {
    feat::apply_group(nodes).await.stringify_err()
}
