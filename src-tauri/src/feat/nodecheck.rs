//! Per-node Google / GitHub health scan on top of the running core.
//!
//! The scan never switches the user's selected node. Instead it appends one loopback `mixed`
//! listener per node to the *runtime* configuration, reloads the core with that payload, probes
//! every listener concurrently, then reloads the untouched configuration and restores the group
//! selections it observed on the way in.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clash_verge_nodecheck::NodeProbe;
use serde_yaml_ng::{Mapping, Value};
use tauri_plugin_mihomo::models::ProxyType;

use crate::config::Config;
use crate::core::handle;
use crate::utils::yaml_emitter;

/// Name of the selector group this feature owns in the profile.
pub const GROUP_NAME: &str = "🌟 纯净节点";
/// Group whose first entry should become the clean-node group when it exists.
const GOOGLE_GROUP: &str = "Google";
const LISTENER_PREFIX: &str = "nv-nodecheck-";
/// A failed reload must not run forever when the core is wedged.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
const CONCURRENCY: usize = 8;

/// Result of writing the recommendation back into Clash.
#[derive(Debug, Clone, serde::Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ApplyOutcome {
    pub applied: usize,
    /// Whether the group was also written into the profile's merge extension.
    pub persisted: bool,
    /// Extra explanation for the UI when persistence was skipped.
    pub note: Option<String>,
}

async fn runtime_mapping() -> Result<Mapping> {
    let runtime = Config::runtime().await;
    let runtime = runtime.latest_arc();
    runtime
        .config
        .clone()
        .ok_or_else(|| anyhow!("运行时配置尚未生成，请等待内核启动完成"))
}

async fn runtime_yaml() -> Result<String> {
    let config = runtime_mapping().await?;
    Ok(yaml_emitter::to_mihomo_config_string(&config)?)
}

async fn put_payload(payload: &str) -> Result<()> {
    let context = handle::Handle::mihomo().load_ctx();
    let response = context
        .build_request(reqwest::Method::PUT, "/configs")?
        .query(&[("force", "true")])
        .json(&serde_json::json!({ "payload": payload }))
        .timeout(RELOAD_TIMEOUT)
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status();
        let detail = response.text().await.unwrap_or_default();
        bail!("内核拒绝新配置（{status}）：{detail}");
    }
    Ok(())
}

fn key(name: &str) -> Value {
    Value::from(name)
}

fn map_str(map: &Mapping, name: &str) -> Option<std::string::String> {
    map.get(key(name))
        .and_then(Value::as_str)
        .map(std::string::ToString::to_string)
}

fn listener(index: usize, node: &str, port: u16) -> Value {
    let mut item = Mapping::new();
    item.insert(key("name"), Value::from(format!("{LISTENER_PREFIX}{index}")));
    item.insert(key("type"), Value::from("mixed"));
    item.insert(key("listen"), Value::from("127.0.0.1"));
    item.insert(key("port"), Value::from(u64::from(port)));
    item.insert(key("udp"), Value::Bool(false));
    item.insert(key("proxy"), Value::from(node));
    Value::Mapping(item)
}

fn reserve_ports(count: usize) -> Result<Vec<u16>> {
    let mut sockets = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let socket = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        ports.push(socket.local_addr()?.port());
        sockets.push(socket);
    }
    drop(sockets);
    Ok(ports)
}

async fn wait_ports(ports: &[u16]) -> Result<()> {
    for _ in 0..50 {
        let ready = ports.iter().all(|port| {
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], *port)),
                Duration::from_millis(150),
            )
            .is_ok()
        });
        if ready {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!("节点入口未在预期时间内就绪，请确认内核版本支持 listeners")
}

/// Node names from the running core, in the order the core lists them.
pub async fn list_nodes() -> Result<Vec<std::string::String>> {
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let groups = [
        ProxyType::Selector,
        ProxyType::URLTest,
        ProxyType::Fallback,
        ProxyType::LoadBalance,
        ProxyType::Relay,
    ];
    let mut nodes: Vec<std::string::String> = proxies
        .proxies
        .values()
        .filter(|proxy| !groups.contains(&proxy.proxy_type))
        .filter(|proxy| proxy.all.is_none())
        .filter(|proxy| {
            !matches!(
                proxy.proxy_type,
                ProxyType::Direct
                    | ProxyType::Reject
                    | ProxyType::RejectDrop
                    | ProxyType::Compatible
                    | ProxyType::Pass
                    | ProxyType::PassRule
                    | ProxyType::Dns
            )
        })
        .filter(|proxy| !proxy.name.is_empty())
        .map(|proxy| proxy.name.to_string())
        .collect();
    nodes.sort();
    Ok(nodes)
}

fn selections(proxies: &tauri_plugin_mihomo::models::Proxies) -> Vec<(std::string::String, std::string::String)> {
    proxies
        .proxies
        .values()
        .filter(|proxy| proxy.proxy_type == ProxyType::Selector)
        .filter_map(|proxy| proxy.now.as_ref().map(|now| (proxy.name.to_string(), now.to_string())))
        .collect()
}

async fn restore_selections(previous: Vec<(std::string::String, std::string::String)>) {
    let mihomo = handle::Handle::mihomo();
    for (group, node) in previous {
        // A group may have vanished when the profile changed mid-scan.
        let _ = mihomo.select_node_for_group(&group, &node).await;
    }
}

/// Probe every requested node and stream each finished node back to the UI.
pub async fn scan<F>(
    nodes: Vec<std::string::String>,
    timeout_ms: u64,
    with_exit_ip: bool,
    speed_limit_bytes: Option<u64>,
    on_done: F,
) -> Result<Vec<NodeProbe>>
where
    F: Fn(&NodeProbe) + Send + Sync + 'static,
{
    let original = runtime_yaml().await?;
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let available: HashSet<std::string::String> =
        proxies.proxies.keys().map(std::string::ToString::to_string).collect();

    let mut targets: Vec<std::string::String> = nodes.into_iter().filter(|node| available.contains(node)).collect();
    targets.dedup();
    if targets.is_empty() {
        bail!("运行配置里没有可检测的节点，请先刷新订阅");
    }

    let snapshot = selections(&proxies);
    let ports = reserve_ports(targets.len())?;

    let mut config: Value = serde_yaml_ng::from_str(&original)?;
    let listeners: Vec<Value> = targets
        .iter()
        .zip(ports.iter())
        .enumerate()
        .map(|(index, (node, port))| listener(index, node, *port))
        .collect();
    {
        let root = config
            .as_mapping_mut()
            .ok_or_else(|| anyhow!("运行时配置不是映射结构"))?;
        match root.get_mut(key("listeners")) {
            Some(Value::Sequence(existing)) => existing.extend(listeners),
            _ => {
                root.insert(key("listeners"), Value::Sequence(listeners));
            }
        }
    }

    put_payload(&serde_yaml_ng::to_string(&config)?).await?;
    wait_ports(&ports).await?;

    let scan_targets: Vec<(std::string::String, u16)> = targets.iter().cloned().zip(ports.iter().copied()).collect();
    let results = clash_verge_nodecheck::check_nodes(
        scan_targets,
        CONCURRENCY,
        Duration::from_millis(timeout_ms.clamp(2000, 120_000)),
        with_exit_ip,
        speed_limit_bytes,
        on_done,
    )
    .await;

    // Always hand the core its own configuration back.
    if let Err(error) = put_payload(&original).await {
        clash_verge_logging::logging!(
            warn,
            clash_verge_logging::Type::Core,
            "节点检测结束后恢复配置失败（重启内核即可恢复）: {error:#}"
        );
    }
    restore_selections(snapshot).await;

    Ok(results)
}

fn build_group(nodes: &[std::string::String]) -> Mapping {
    let mut group = Mapping::new();
    group.insert(key("name"), Value::from(GROUP_NAME));
    group.insert(key("type"), Value::from("select"));
    group.insert(
        key("proxies"),
        Value::Sequence(nodes.iter().map(|node| Value::from(node.clone())).collect()),
    );
    group
}

fn group_is(group: &Value, name: &str) -> bool {
    group
        .as_mapping()
        .and_then(|mapping| map_str(mapping, "name"))
        .is_some_and(|current| current == name)
}

/// Write the recommendation into the runtime config and select it under Google.
pub async fn apply_group(nodes: Vec<std::string::String>) -> Result<ApplyOutcome> {
    if nodes.is_empty() {
        bail!("没有符合条件的节点，保留现有分组");
    }
    // A restored report may predate a subscription update; only keep nodes the core still knows.
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let nodes: Vec<std::string::String> = nodes
        .into_iter()
        .filter(|node| proxies.proxies.contains_key(node.as_str()))
        .collect();
    if nodes.is_empty() {
        bail!("候选节点已不在当前订阅中，请重新检测");
    }
    let original = runtime_yaml().await?;
    let mut config: Value = serde_yaml_ng::from_str(&original)?;
    let root = config
        .as_mapping_mut()
        .ok_or_else(|| anyhow!("运行时配置不是映射结构"))?;

    let group = Value::Mapping(build_group(&nodes));
    match root.get_mut(key("proxy-groups")) {
        Some(Value::Sequence(groups)) => {
            groups.retain(|existing| !group_is(existing, GROUP_NAME));
            groups.insert(0, group.clone());
            for existing in groups.iter_mut().skip(1) {
                if !group_is(existing, GOOGLE_GROUP) {
                    continue;
                }
                if let Some(Value::Sequence(members)) = existing
                    .as_mapping_mut()
                    .and_then(|mapping| mapping.get_mut(key("proxies")))
                {
                    members.retain(|member| member.as_str() != Some(GROUP_NAME));
                    members.insert(0, Value::from(GROUP_NAME));
                }
            }
        }
        _ => {
            root.insert(key("proxy-groups"), Value::Sequence(vec![group]));
        }
    }

    put_payload(&serde_yaml_ng::to_string(&config)?).await?;
    let _ = handle::Handle::mihomo()
        .select_node_for_group(GOOGLE_GROUP, GROUP_NAME)
        .await;

    match persist_group_extension(&nodes).await {
        Ok(()) => Ok(ApplyOutcome {
            applied: nodes.len(),
            persisted: true,
            note: None,
        }),
        Err(error) => Ok(ApplyOutcome {
            applied: nodes.len(),
            persisted: false,
            note: Some(format!(
                "已在本次运行中生效，但未能写入订阅扩展：{error}。重启或刷新订阅后分组会消失。"
            )),
        }),
    }
}

/// Keep the group across restarts through the profile's `groups` extension.
///
/// The group list is rebuilt by `use_seq` on every profile activation, so this is the only place
/// where a custom group survives a subscription refresh, and the only place that controls its
/// member order.
async fn persist_group_extension(nodes: &[std::string::String]) -> Result<()> {
    let profiles = Config::profiles().await;
    let profiles = profiles.latest_arc();
    let current = profiles.current.clone().ok_or_else(|| anyhow!("没有激活的订阅"))?;
    let item = profiles.get_item(&current)?;
    let groups_uid = item
        .option
        .as_ref()
        .and_then(|option| option.groups.clone())
        .ok_or_else(|| anyhow!("当前订阅未绑定「分组」扩展，请在「订阅 → 编辑 → 分组」创建后重试"))?;

    let existing = crate::cmd::read_profile_file(groups_uid.to_string())
        .await
        .map_err(|error| anyhow!("读取分组扩展失败：{error}"))?;
    let mut extension: Value = if existing.trim().is_empty() {
        Value::Null
    } else {
        serde_yaml_ng::from_str(&existing).map_err(|error| anyhow!("分组扩展不是合法 YAML：{error}"))?
    };
    if extension.is_null() {
        extension = Value::Mapping(Mapping::new());
    }

    let root = extension
        .as_mapping_mut()
        .ok_or_else(|| anyhow!("分组扩展顶层必须是映射"))?;
    let group = Value::Mapping(build_group(nodes));
    match root.get_mut(key("prepend")) {
        Some(Value::Sequence(items)) => {
            items.retain(|item| !group_is(item, GROUP_NAME));
            items.insert(0, group);
        }
        _ => {
            root.insert(key("prepend"), Value::Sequence(vec![group]));
        }
    }
    // Drop a same-named group coming from the subscription itself, so the name stays unique.
    match root.get_mut(key("delete")) {
        Some(Value::Sequence(items)) => {
            if !items.iter().any(|item| item.as_str() == Some(GROUP_NAME)) {
                items.push(Value::from(GROUP_NAME));
            }
        }
        _ => {
            root.insert(key("delete"), Value::Sequence(vec![Value::from(GROUP_NAME)]));
        }
    }

    let outcome = crate::cmd::save_profile_file(groups_uid.to_string(), Some(serde_yaml_ng::to_string(&extension)?))
        .await
        .map_err(|error| anyhow!("保存分组扩展失败：{error}"))?;
    if !outcome.is_valid() {
        bail!("分组扩展未通过校验：{outcome}");
    }
    Ok(())
}
