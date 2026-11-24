//! Per-node Google / GitHub health scan on top of the running core, plus the group writer.
//!
//! The scan is a backend-owned task: leaving the page no longer stops it. The page re-attaches by
//! reading [`scan_snapshot`] and listening for [`EVENT_PROBE`] / [`EVENT_DONE`].
//!
//! The scan never switches the user's selected node. It appends one loopback `mixed` listener per
//! node to the *runtime* configuration, reloads the core with that payload, probes every listener
//! concurrently, then reloads the untouched configuration and restores the selections it saw.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow, bail};
use clash_verge_nodecheck::NodeProbe;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use tauri::Emitter;
use tauri_plugin_mihomo::models::ProxyType;

use crate::config::Config;
use crate::core::handle;
use crate::utils::yaml_emitter;

/// Selector that fans out to the five clean regions.
pub const GROUP_PURE: &str = "🌟 纯净节点";
/// Selector used by the Anthropic rules.
pub const GROUP_CLAUDE: &str = "Claude Code";
/// Every node in the subscription, kept in sync by `include-all`.
pub const GROUP_ALL: &str = "⚡ 全部节点";

/// Group order written into the profile, top to bottom.
pub const REGION_GROUPS: [&str; 7] = ["美国", "台湾", "新加坡", "日本", "香港", "多国", "俄罗斯"];
/// Regions the pure / Claude selectors point at.
const CLEAN_SOURCES: [&str; 5] = ["美国", "台湾", "新加坡", "日本", "多国"];
/// Countries collapsed into `多国`.
const MULTI_COUNTRIES: [&str; 8] = ["GB", "CA", "ES", "IN", "TR", "IT", "NL", "DE"];
/// Subscription metadata entries are not nodes.
const METADATA_FILTER: &str = "官网|到期|剩余|流量|时间|重置|群|频道|跳转域名|请勿连接|勿连接";
const EXCLUDED_TYPES: &str = "Direct|Reject|RejectDrop|Compatible|Pass|PassRule|Dns";

pub const EVENT_PROBE: &str = "nodecheck://probe";
pub const EVENT_DONE: &str = "nodecheck://done";

const LISTENER_PREFIX: &str = "nv-nodecheck-";
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
const CONCURRENCY: usize = 8;

/// One node the page judged clean, with the exit region it reported.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct VettedNode {
    pub node: String,
    pub country: Option<String>,
}

/// Members written per group.
#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct GroupSummary {
    pub name: String,
    pub members: usize,
}

/// Result of writing the recommendation into the profile.
#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ApplyOutcome {
    pub applied: usize,
    pub persisted: bool,
    pub note: Option<String>,
    pub groups: Vec<GroupSummary>,
}

/// A scan the page can re-attach to at any time.
#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshot {
    pub running: bool,
    pub total: usize,
    pub done: usize,
    pub started_at: u64,
    pub probes: Vec<NodeProbe>,
    pub error: Option<String>,
}

#[derive(Default)]
struct ScanState {
    running: bool,
    total: usize,
    started_at: u64,
    probes: Vec<NodeProbe>,
    error: Option<String>,
}

static SCAN: LazyLock<Mutex<ScanState>> = LazyLock::new(|| Mutex::new(ScanState::default()));

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn lock_scan() -> std::sync::MutexGuard<'static, ScanState> {
    // A poisoned mutex must not stop the page from reading the last report.
    SCAN.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Current scan, ordered by completion.
pub fn scan_snapshot() -> ScanSnapshot {
    let state = lock_scan();
    ScanSnapshot {
        running: state.running,
        total: state.total,
        done: state.probes.len(),
        started_at: state.started_at,
        probes: state.probes.clone(),
        error: state.error.clone(),
    }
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
pub async fn list_nodes() -> Result<Vec<String>> {
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let groups = [
        ProxyType::Selector,
        ProxyType::URLTest,
        ProxyType::Fallback,
        ProxyType::LoadBalance,
        ProxyType::Relay,
    ];
    let mut nodes: Vec<String> = proxies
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

fn selections(proxies: &tauri_plugin_mihomo::models::Proxies) -> Vec<(String, String)> {
    proxies
        .proxies
        .values()
        .filter(|proxy| proxy.proxy_type == ProxyType::Selector)
        .filter_map(|proxy| proxy.now.as_ref().map(|now| (proxy.name.to_string(), now.to_string())))
        .collect()
}

async fn restore_selections(previous: Vec<(String, String)>) {
    let mihomo = handle::Handle::mihomo();
    for (group, node) in previous {
        // A group may have vanished when the profile changed mid-scan.
        let _ = mihomo.select_node_for_group(&group, &node).await;
    }
}

/// Start a scan in the backend. Returns as soon as the task is scheduled.
pub async fn start_scan(
    nodes: Vec<String>,
    timeout_ms: u64,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
) -> Result<()> {
    {
        let mut state = lock_scan();
        if state.running {
            bail!("已有检测在进行中");
        }
        state.running = true;
        state.total = nodes.len();
        state.probes.clear();
        state.error = None;
        state.started_at = now_ms();
    }

    tokio::spawn(async move {
        let outcome = run_scan(nodes, timeout_ms, with_exit_ip, speed_limit).await;
        {
            let mut state = lock_scan();
            state.running = false;
            if let Err(error) = outcome {
                state.error = Some(format!("{error:#}"));
            }
        }
        let _ = handle::Handle::app_handle().emit(EVENT_DONE, scan_snapshot());
    });

    Ok(())
}

async fn run_scan(nodes: Vec<String>, timeout_ms: u64, with_exit_ip: bool, speed_limit: Option<u64>) -> Result<()> {
    let original = runtime_yaml().await?;
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let available: HashSet<String> = proxies.proxies.keys().map(std::string::ToString::to_string).collect();

    let mut targets: Vec<String> = nodes.into_iter().filter(|node| available.contains(node)).collect();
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

    let scan_targets: Vec<(String, u16)> = targets.iter().cloned().zip(ports.iter().copied()).collect();
    clash_verge_nodecheck::check_nodes(
        scan_targets,
        CONCURRENCY,
        Duration::from_millis(timeout_ms.clamp(2000, 120_000)),
        with_exit_ip,
        speed_limit,
        |probe| {
            {
                let mut state = lock_scan();
                match state.probes.iter_mut().find(|item| item.node == probe.node) {
                    Some(slot) => *slot = probe.clone(),
                    None => state.probes.push(probe.clone()),
                }
            }
            let _ = handle::Handle::app_handle().emit(EVENT_PROBE, probe.clone());
        },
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

    Ok(())
}

/// Region a node belongs to: the subscription name wins, the measured exit is the fallback.
fn region_of(node: &str, country: Option<&str>) -> Option<&'static str> {
    if let Some(region) = region_by_name(node) {
        return Some(region);
    }
    let code = country?.to_ascii_uppercase();
    match code.as_str() {
        "US" => Some("美国"),
        "TW" => Some("台湾"),
        "SG" => Some("新加坡"),
        "JP" => Some("日本"),
        "HK" => Some("香港"),
        "RU" => Some("俄罗斯"),
        other if MULTI_COUNTRIES.contains(&other) => Some("多国"),
        _ => None,
    }
}

fn region_by_name(node: &str) -> Option<&'static str> {
    const RULES: [(&str, &[&str]); 7] = [
        (
            "美国",
            &[
                "美国",
                "美國",
                "united states",
                "america",
                "洛杉矶",
                "圣何塞",
                "西雅图",
                "达拉斯",
                "纽约",
                "硅谷",
            ],
        ),
        ("台湾", &["台湾", "臺灣", "taiwan"]),
        ("新加坡", &["新加坡", "狮城", "singapore"]),
        ("日本", &["日本", "japan", "东京", "大阪", "tokyo", "osaka"]),
        ("香港", &["香港", "hong kong", "hongkong"]),
        ("俄罗斯", &["俄罗斯", "俄国", "russia", "moscow", "莫斯科"]),
        (
            "多国",
            &[
                "英国",
                "伦敦",
                "britain",
                "england",
                "london",
                "加拿大",
                "canada",
                "toronto",
                "西班牙",
                "spain",
                "印度",
                "india",
                "土耳其",
                "turkey",
                "意大利",
                "italy",
                "荷兰",
                "netherlands",
                "德国",
                "germany",
                "法兰克福",
            ],
        ),
    ];
    let lowered = node.to_ascii_lowercase();
    for (region, keywords) in RULES {
        if keywords.iter().any(|keyword| {
            if keyword.is_ascii() {
                lowered.contains(keyword)
            } else {
                node.contains(keyword)
            }
        }) {
            return Some(region);
        }
    }

    // Two-letter codes only count as whole tokens, so "us" never matches "usage".
    let tokens: Vec<&str> = lowered
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    const CODE_RULES: [(&str, [&str; 3]); 7] = [
        ("美国", ["us", "usa", "la"]),
        ("台湾", ["tw", "twn", "tpe"]),
        ("新加坡", ["sg", "sgp", "sin"]),
        ("日本", ["jp", "jpn", "tyo"]),
        ("香港", ["hk", "hkg", "hkg"]),
        ("俄罗斯", ["ru", "rus", "mow"]),
        ("多国", ["uk", "gb", "eu"]),
    ];
    for (region, codes) in CODE_RULES {
        if codes.iter().any(|code| tokens.contains(code)) {
            return Some(region);
        }
    }
    None
}

fn group_with_members(name: &str, members: &[String]) -> Value {
    let mut group = Mapping::new();
    group.insert(key("name"), Value::from(name));
    group.insert(key("type"), Value::from("select"));
    group.insert(
        key("proxies"),
        Value::Sequence(members.iter().map(|member| Value::from(member.clone())).collect()),
    );
    group.insert(key("empty-fallback"), Value::from("REJECT"));
    Value::Mapping(group)
}

fn all_nodes_group() -> Value {
    let mut group = Mapping::new();
    group.insert(key("name"), Value::from(GROUP_ALL));
    group.insert(key("type"), Value::from("select"));
    group.insert(key("include-all"), Value::Bool(true));
    group.insert(key("exclude-filter"), Value::from(METADATA_FILTER));
    group.insert(key("exclude-type"), Value::from(EXCLUDED_TYPES));
    group.insert(key("empty-fallback"), Value::from("REJECT"));
    Value::Mapping(group)
}

fn clean_selector(name: &str) -> Value {
    let members: Vec<String> = CLEAN_SOURCES.iter().map(std::string::ToString::to_string).collect();
    group_with_members(name, &members)
}

fn plan_groups(entries: &[VettedNode], available: &HashSet<String>) -> (Vec<Value>, Vec<GroupSummary>) {
    let mut buckets: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();

    for entry in entries {
        if !available.contains(&entry.node) || !seen.insert(entry.node.clone()) {
            continue;
        }
        if let Some(region) = region_of(&entry.node, entry.country.as_deref()) {
            buckets.entry(region).or_default().push(entry.node.clone());
        }
    }

    let mut groups = Vec::with_capacity(REGION_GROUPS.len() + 3);
    let mut summaries = Vec::with_capacity(REGION_GROUPS.len() + 3);

    groups.push(clean_selector(GROUP_PURE));
    summaries.push(GroupSummary {
        name: GROUP_PURE.to_owned(),
        members: CLEAN_SOURCES.len(),
    });

    for region in REGION_GROUPS {
        let members = buckets.remove(region).unwrap_or_default();
        summaries.push(GroupSummary {
            name: region.to_owned(),
            members: members.len(),
        });
        groups.push(group_with_members(region, &members));
    }

    groups.push(clean_selector(GROUP_CLAUDE));
    summaries.push(GroupSummary {
        name: GROUP_CLAUDE.to_owned(),
        members: CLEAN_SOURCES.len(),
    });

    groups.push(all_nodes_group());
    summaries.push(GroupSummary {
        name: GROUP_ALL.to_owned(),
        members: 0,
    });

    (groups, summaries)
}

fn owned_group_names() -> Vec<String> {
    let mut names = vec![
        GROUP_PURE.to_owned(),
        GROUP_CLAUDE.to_owned(),
        GROUP_ALL.to_owned(),
        "⚡ 全部节点-自动".to_owned(),
        "🚫 排除香港俄罗斯-手动".to_owned(),
    ];
    names.extend(REGION_GROUPS.iter().map(std::string::ToString::to_string));
    names
}

/// Write the curated groups into the profile's `groups` extension.
pub async fn apply_groups(entries: Vec<VettedNode>) -> Result<ApplyOutcome> {
    if entries.is_empty() {
        bail!("没有通过检测的节点，保留现有分组");
    }
    let proxies = handle::Handle::mihomo().get_proxies().await?;
    let available: HashSet<String> = proxies.proxies.keys().map(std::string::ToString::to_string).collect();
    let (groups, summaries) = plan_groups(&entries, &available);
    let applied: usize = summaries.iter().map(|summary| summary.members).sum();

    match persist_groups(&groups).await {
        Ok(()) => Ok(ApplyOutcome {
            applied,
            persisted: true,
            note: None,
            groups: summaries,
        }),
        Err(error) => Ok(ApplyOutcome {
            applied,
            persisted: false,
            note: Some(format!(
                "未能写入订阅扩展：{error}。请确认当前订阅已绑定「分组」扩展后重试。"
            )),
            groups: summaries,
        }),
    }
}

async fn persist_groups(groups: &[Value]) -> Result<()> {
    let profiles = Config::profiles().await;
    let profiles = profiles.latest_arc();
    let current = profiles.current.clone().ok_or_else(|| anyhow!("没有激活的订阅"))?;
    let item = profiles.get_item(&current)?;
    let groups_uid = item
        .option
        .as_ref()
        .and_then(|option| option.groups.clone())
        .ok_or_else(|| anyhow!("当前订阅未绑定「分组」扩展"))?;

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
    root.insert(key("prepend"), Value::Sequence(groups.iter().cloned().collect()));
    root.insert(
        key("delete"),
        Value::Sequence(owned_group_names().into_iter().map(Value::from).collect()),
    );
    if root.get(key("append")).is_none() {
        root.insert(key("append"), Value::Sequence(Vec::new()));
    }

    let outcome = crate::cmd::save_profile_file(groups_uid.to_string(), Some(serde_yaml_ng::to_string(&extension)?))
        .await
        .map_err(|error| anyhow!("保存分组扩展失败：{error}"))?;
    if !outcome.is_valid() {
        bail!("分组扩展未通过校验：{outcome}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_map_to_the_expected_region() {
        assert_eq!(region_by_name("美国 A"), Some("美国"));
        assert_eq!(region_by_name("台湾 F"), Some("台湾"));
        assert_eq!(region_by_name("[Vless] 日本 [直连-2]"), Some("日本"));
        assert_eq!(region_by_name("新加坡 1 直连 CTCM"), Some("新加坡"));
        assert_eq!(region_by_name("荷兰"), Some("多国"));
        assert_eq!(region_by_name("德国"), Some("多国"));
        assert_eq!(region_by_name("俄罗斯"), Some("俄罗斯"));
        assert_eq!(region_by_name("北京"), None);
    }

    #[test]
    fn group_plan_keeps_order_and_counts() {
        let entries: Vec<VettedNode> = ["美国 A", "台湾 A", "美国 B", "英国 A"]
            .iter()
            .map(|node| VettedNode {
                node: (*node).to_owned(),
                country: None,
            })
            .collect();
        let available: HashSet<String> = entries.iter().map(|entry| entry.node.clone()).collect();
        let (groups, summaries) = plan_groups(&entries, &available);
        assert_eq!(groups.len(), REGION_GROUPS.len() + 3);
        let usa = summaries
            .iter()
            .find(|summary| summary.name == "美国")
            .expect("usa summary");
        assert_eq!(usa.members, 2);
        let multi = summaries
            .iter()
            .find(|summary| summary.name == "多国")
            .expect("multi summary");
        assert_eq!(multi.members, 1);
    }
}
