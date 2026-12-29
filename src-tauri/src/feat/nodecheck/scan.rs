use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_nodecheck::{NodeProbe, Outcome, ProbeStatus, RelayMeta};
use md5::{Digest as _, Md5};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};
use tauri_plugin_mihomo::models::{ProxyType, VehicleType};
use tauri_plugin_shell::ShellExt as _;
use tokio::{fs, net::TcpStream, process::Command};

use super::relay::{self, RelayCandidate, RelayPool, RelayZone};
use super::{METADATA, exact_name, key};
use crate::config::{Config, profiles::PROFILE_WRITE_LOCK};
use crate::core::handle::Handle;
use crate::utils::dirs;

const CONCURRENCY: usize = 6;
const RELAY_CONCURRENCY: usize = 2;
const START_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanPhase {
    #[default]
    Idle,
    Direct,
    RelayRescue,
}

#[derive(Default, Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshot {
    pub running: bool,
    pub phase: ScanPhase,
    pub profile_uid: Option<String>,
    pub nodes: Vec<String>,
    pub started_at: u64,
    pub probes: Vec<NodeProbe>,
    pub relay_pools: Vec<RelayPool>,
    pub error: Option<String>,
}

static SCAN: Mutex<ScanSnapshot> = Mutex::new(ScanSnapshot {
    running: false,
    phase: ScanPhase::Idle,
    profile_uid: None,
    nodes: Vec::new(),
    started_at: 0,
    probes: Vec::new(),
    relay_pools: Vec::new(),
    error: None,
});

fn lock_scan() -> std::sync::MutexGuard<'static, ScanSnapshot> {
    SCAN.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn clear_scan() -> Result<()> {
    let mut scan = lock_scan();
    if scan.running {
        bail!("请等待本次检测结束");
    }
    *scan = ScanSnapshot::default();
    Ok(())
}

pub fn scan_snapshot() -> ScanSnapshot {
    lock_scan().clone()
}

pub(super) async fn runtime_mapping() -> Result<Mapping> {
    Config::runtime()
        .await
        .latest_arc()
        .config
        .clone()
        .ok_or_else(|| anyhow!("运行时配置尚未生成，请等待内核启动完成"))
}

pub(super) fn direct_names(config: &Mapping) -> impl Iterator<Item = &str> {
    config
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|proxy| {
            let name = proxy.get("name")?.as_str()?;
            let kind = proxy.get("type")?.as_str()?;
            (!matches!(
                kind,
                "direct" | "reject" | "reject-drop" | "pass" | "pass-rule" | "dns" | "compatible"
            ) && !name.is_empty()
                && !METADATA.is_match(name))
            .then_some(name)
        })
}

pub(super) async fn available_nodes(config: &Mapping) -> Result<HashMap<String, Option<String>>> {
    let mut nodes: HashMap<_, _> = direct_names(config).map(|name| (name.to_owned(), None)).collect();
    let Some(declared) = config
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .filter(|map| !map.is_empty())
    else {
        return Ok(nodes);
    };
    let providers = Handle::mihomo().get_proxy_providers().await?;
    for (name, provider) in providers.providers.into_iter().collect::<BTreeMap<_, _>>() {
        if provider.vehicle_type == VehicleType::Compatible || !declared.contains_key(name.as_str()) {
            continue;
        }
        for proxy in provider.proxies {
            if !matches!(
                proxy.proxy_type,
                ProxyType::Direct
                    | ProxyType::Reject
                    | ProxyType::RejectDrop
                    | ProxyType::Compatible
                    | ProxyType::Pass
                    | ProxyType::PassRule
                    | ProxyType::Dns
            ) && !proxy.name.is_empty()
                && !METADATA.is_match(proxy.name.as_str())
            {
                nodes
                    .entry(proxy.name.to_string())
                    .or_insert_with(|| Some(name.clone()));
            }
        }
    }
    Ok(nodes)
}

fn strip_synthesized_relays(config: &mut Mapping, synthesized_clones: &HashSet<String>) {
    if !synthesized_clones.is_empty()
        && let Some(Value::Sequence(proxies)) = config.get_mut("proxies")
    {
        proxies.retain(|proxy| {
            proxy
                .get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !synthesized_clones.contains(name))
        });
    }
    if let Some(Value::Sequence(groups)) = config.get_mut("proxy-groups") {
        groups.retain(|group| {
            group
                .get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !relay::is_relay_group(name) && !super::is_nodecheck_group(name))
        });
    }
    let cleaned = crate::enhance::cleanup_proxy_groups(std::mem::take(config));
    *config = cleaned;
    if let Some(Value::Sequence(groups)) = config.get_mut("proxy-groups") {
        for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
            let has_proxies = group
                .get("proxies")
                .and_then(Value::as_sequence)
                .is_some_and(|items| !items.is_empty());
            let has_use = group
                .get("use")
                .and_then(Value::as_sequence)
                .is_some_and(|items| !items.is_empty());
            let has_include = group.get("include-all").and_then(Value::as_bool).unwrap_or(false)
                || group
                    .get("include-all-proxies")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                || group
                    .get("include-all-providers")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            if !has_proxies && !has_use && !has_include {
                group.insert(key("proxies"), Value::Sequence(vec![key("REJECT")]));
            }
        }
    }
}

pub async fn start_scan(timeout_ms: u64, with_exit_ip: bool, speed_limit: Option<u64>, auto_relay: bool) -> Result<()> {
    let _profile_write = PROFILE_WRITE_LOCK.lock().await;
    if lock_scan().running {
        bail!("已有检测在进行中");
    }
    let profile_uid = Config::profiles()
        .await
        .latest_arc()
        .current
        .as_ref()
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("请先启用一个订阅"))?;
    let mut config = runtime_mapping().await?;
    let manifest = relay::load_profile_manifest(&profile_uid);
    let synthesized_clones: HashSet<String> = manifest.clones.into_iter().map(|clone| clone.name).collect();
    strip_synthesized_relays(&mut config, &synthesized_clones);

    let mut targets: BTreeMap<_, _> = available_nodes(&config).await?.into_iter().collect();
    targets.retain(|name, _| !synthesized_clones.contains(name));
    if targets.is_empty() {
        bail!("当前订阅没有可检测的节点");
    }
    *lock_scan() = ScanSnapshot {
        running: true,
        phase: ScanPhase::Direct,
        nodes: targets.keys().cloned().collect(),
        profile_uid: Some(profile_uid),
        started_at: UNIX_EPOCH.elapsed().unwrap_or_default().as_millis() as u64,
        ..ScanSnapshot::default()
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(2000, 120_000));
    tokio::spawn(async move {
        let task = tokio::spawn(run_scan(
            config,
            targets,
            timeout,
            with_exit_ip,
            speed_limit,
            auto_relay,
        ));
        let outcome = match task.await {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        let mut state = lock_scan();
        state.running = false;
        state.phase = ScanPhase::Idle;
        state.error = outcome.err().map(|error| format!("{error:#}"));
    });
    Ok(())
}

fn reserve_ports(count: usize) -> Result<Vec<u16>> {
    let sockets = (0..count)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .collect::<std::io::Result<Vec<_>>>()?;
    sockets.iter().map(|socket| Ok(socket.local_addr()?.port())).collect()
}

fn mapping(fields: &[(&str, Value)]) -> Value {
    Value::Mapping(fields.iter().map(|(name, value)| (key(name), value.clone())).collect())
}

fn test_config(mut config: Mapping, targets: &BTreeMap<String, Option<String>>, ports: &[u16]) -> Mapping {
    config.retain(|name, _| {
        matches!(
            name.as_str(),
            Some(
                "proxies"
                    | "proxy-groups"
                    | "proxy-providers"
                    | "hosts"
                    | "dns"
                    | "global-client-fingerprint"
                    | "ipv6"
                    | "interface-name"
                    | "tcp-concurrent"
            )
        )
    });
    if let Some(Value::Mapping(dns)) = config.get_mut("dns") {
        dns.remove("listen");
        dns.insert(key("enhanced-mode"), key("redir-host"));
        dns.insert(key("respect-rules"), Value::Bool(false));
    }
    let mut groups = match config.remove("proxy-groups") {
        Some(Value::Sequence(groups)) => groups,
        _ => Vec::new(),
    };
    for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        group.remove("url");
        group.remove("interval");
        group.insert(key("lazy"), Value::Bool(true));
    }
    let mut listeners = Vec::new();
    for (index, ((name, provider), port)) in targets.iter().zip(ports).enumerate() {
        let alias = format!("nodecheck-{}-{index}", nanoid::nanoid!(8));
        let outbound = if let Some(provider) = provider {
            groups.push(mapping(&[
                ("name", key(&alias)),
                ("type", key("select")),
                ("use", Value::Sequence(vec![key(provider)])),
                ("filter", key(&exact_name(name))),
                ("empty-fallback", key("REJECT")),
            ]));
            key(&alias)
        } else {
            key(name)
        };
        listeners.push(mapping(&[
            ("name", key(&alias)),
            ("type", key("mixed")),
            ("listen", key("127.0.0.1")),
            ("port", Value::from(u64::from(*port))),
            ("udp", Value::Bool(false)),
            ("proxy", outbound),
        ]));
    }
    config.insert(key("proxy-groups"), Value::Sequence(groups));
    config.insert(key("listeners"), Value::Sequence(listeners));
    config.insert(key("rules"), Value::Sequence(vec![key("MATCH,REJECT")]));
    config.insert(key("log-level"), key("warning"));
    config
}

async fn stage_providers(config: &mut Mapping, root: &Path, scratch: &Path) -> Result<()> {
    let Some(Value::Mapping(providers)) = config.get_mut("proxy-providers") else {
        return Ok(());
    };
    for (index, provider) in providers.values_mut().filter_map(Value::as_mapping_mut).enumerate() {
        provider.remove("health-check");
        provider.remove("interval");
        let kind = provider.get("type").and_then(Value::as_str).unwrap_or_default();
        if kind == "inline" {
            continue;
        }
        let source = provider
            .get("path")
            .and_then(Value::as_str)
            .map(|path| root.join(path))
            .or_else(|| {
                let url = provider.get("url")?.as_str()?;
                Some(root.join("proxies").join(format!("{:x}", Md5::digest(url.as_bytes()))))
            });
        let name = format!("provider-{index}");
        let copied = if let Some(source) = source {
            match fs::copy(&source, scratch.join(&name)).await {
                Ok(_) => true,
                Err(error) if kind == "http" && error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error).context("复制节点提供者缓存失败"),
            }
        } else {
            false
        };
        if copied {
            provider.insert(key("type"), key("file"));
        }
        provider.insert(key("path"), key(&name));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn physical_interface() -> Option<String> {
    let result = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .await
        .ok()?;
    let output = String::from_utf8(result.stdout).ok()?;
    output.lines().find_map(|line| {
        let name = line.trim().strip_prefix("interface:")?.trim();
        (!name.is_empty()
            && !["utun", "tun", "tap", "lo", "ipsec"]
                .iter()
                .any(|prefix| name.starts_with(prefix)))
        .then(|| name.to_owned())
    })
}

async fn wait_ports(ports: &[u16]) {
    for port in ports {
        while TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).await.is_err() {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }
}

fn core_stopped(status: std::io::Result<ExitStatus>) -> anyhow::Error {
    match status {
        Ok(status) => anyhow!("检测内核提前退出（{status}）"),
        Err(error) => anyhow!("读取检测内核状态失败：{error}"),
    }
}

async fn shutdown_requested() {
    while !Handle::global().is_exiting() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn is_transport_failure(outcome: Option<&Outcome>) -> bool {
    matches!(
        outcome.map(|item| item.status),
        Some(ProbeStatus::Timeout | ProbeStatus::NetworkError | ProbeStatus::TlsError)
    )
}

fn is_relay_transport_healthy(outcome: Option<&Outcome>) -> bool {
    matches!(
        outcome.map(|item| item.status),
        Some(
            ProbeStatus::GoogleOk
                | ProbeStatus::GithubOk
                | ProbeStatus::CaptchaOrRateLimit
                | ProbeStatus::Blocked
                | ProbeStatus::Consent
                | ProbeStatus::Login
                | ProbeStatus::HkRedirect
                | ProbeStatus::RegionalDomain
        )
    )
}

fn is_relay_eligible(probe: &NodeProbe) -> bool {
    probe.candidate
        || (is_relay_transport_healthy(probe.google.as_ref()) && is_relay_transport_healthy(probe.github.as_ref()))
}

fn relay_latency_ms(probe: &NodeProbe) -> u64 {
    let headers: Vec<u64> = [probe.google.as_ref(), probe.github.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|o| o.header_ms)
        .collect();
    let base_header = if headers.is_empty() {
        probe.rank_key_ms.unwrap_or(2000)
    } else {
        headers.iter().sum::<u64>() / headers.len() as u64
    };
    if probe.speed.is_some() {
        return base_header;
    }
    let body_samples: Vec<u64> = [probe.google.as_ref(), probe.github.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|o| o.header_ms.map(|h| o.total_ms.saturating_sub(h)))
        .collect();
    let body_penalty = if body_samples.is_empty() {
        0
    } else {
        (body_samples.iter().sum::<u64>() / body_samples.len() as u64) / 2
    };
    base_header.saturating_add(body_penalty)
}

fn is_unstable_server(failed: usize, total: usize) -> bool {
    failed >= 2 && failed * 2 >= total
}

async fn run_mihomo_probe_pass<F>(
    runtime: Mapping,
    targets: BTreeMap<String, Option<String>>,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
    concurrency: usize,
    should_stage_providers: bool,
    on_done: F,
) -> Result<Vec<NodeProbe>>
where
    F: Fn(&NodeProbe) + Send + Sync + 'static,
{
    let ports = reserve_ports(targets.len())?;
    let scratch = tempfile::Builder::new().prefix("clash-nodecheck-").tempdir()?;
    let mut config = test_config(runtime, &targets, &ports);
    let root = dirs::app_home_dir()?;
    if should_stage_providers {
        stage_providers(&mut config, &root, scratch.path()).await?;
    }
    for asset in clash_verge_runtime_bundle::GEO_ASSETS {
        if fs::try_exists(root.join(asset)).await? {
            fs::copy(root.join(asset), scratch.path().join(asset)).await?;
        }
    }
    #[cfg(target_os = "macos")]
    if !config.contains_key("interface-name")
        && let Some(interface) = physical_interface().await
    {
        config.insert(key("interface-name"), key(&interface));
    }

    let file = scratch.path().join("config.yaml");
    fs::write(
        &file,
        clash_verge_config_render::mihomo_yaml::serialize_for_export(&config)?,
    )
    .await?;
    let executable = Config::verge().await.latest_arc().get_valid_clash_core();
    let standard: std::process::Command = Handle::app_handle().shell().sidecar(executable.as_str())?.into();
    let mut core = Command::from(standard)
        .arg("-d")
        .arg(scratch.path())
        .arg("-f")
        .arg(file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("启动独立检测内核失败")?;

    let outcome = async {
        tokio::select! {
            status = core.wait() => return Err(core_stopped(status)),
            ready = tokio::time::timeout(START_TIMEOUT, wait_ports(&ports)) => {
                ready.context("检测内核未能在预期内启动全部节点入口")?;
            }
            () = shutdown_requested() => bail!("应用即将退出"),
        }
        let count = targets.len();
        let endpoints = targets.into_keys().zip(ports).collect();
        let probes = tokio::select! {
            status = core.wait() => return Err(core_stopped(status)),
            probes = clash_verge_nodecheck::check_nodes(endpoints, concurrency, timeout, with_exit_ip, speed_limit, on_done) => probes,
            () = shutdown_requested() => bail!("应用即将退出"),
        };
        if probes.len() != count {
            bail!("部分节点检测未完成");
        }
        Ok(probes)
    }
    .await;
    let cleanup = core.kill().await;
    let probes = outcome?;
    cleanup.context("停止检测内核失败")?;
    Ok(probes)
}

async fn run_scan(
    runtime: Mapping,
    targets: BTreeMap<String, Option<String>>,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
    auto_relay: bool,
) -> Result<()> {
    let phase1_probes = run_mihomo_probe_pass(
        runtime.clone(),
        targets,
        timeout,
        with_exit_ip,
        speed_limit,
        CONCURRENCY,
        true,
        |probe| {
            lock_scan().probes.push(probe.clone());
        },
    )
    .await?;

    if !auto_relay {
        return Ok(());
    }

    let direct_proxy_maps: HashMap<String, Mapping> = runtime
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let map = item.as_mapping()?;
            let name = map.get("name")?.as_str()?;
            (!map.contains_key("dialer-proxy")).then(|| (name.to_owned(), map.clone()))
        })
        .collect();

    let rescue_targets: Vec<String> = phase1_probes
        .iter()
        .filter(|probe| {
            !probe.candidate
                && direct_proxy_maps.contains_key(&probe.node)
                && (is_transport_failure(probe.google.as_ref()) || is_transport_failure(probe.github.as_ref()))
        })
        .map(|probe| probe.node.clone())
        .collect();

    if rescue_targets.is_empty() {
        return Ok(());
    }

    let mut server_stats: HashMap<String, (usize, usize)> = HashMap::new();
    for probe in &phase1_probes {
        let Some(server) = direct_proxy_maps
            .get(&probe.node)
            .and_then(|map| map.get("server"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let server_key = server.trim().to_ascii_lowercase();
        if server_key.is_empty() {
            continue;
        }
        let entry = server_stats.entry(server_key).or_insert((0, 0));
        entry.0 += 1;
        if !probe.candidate
            && (is_transport_failure(probe.google.as_ref()) || is_transport_failure(probe.github.as_ref()))
        {
            entry.1 += 1;
        }
    }

    let failed_servers: HashSet<String> = server_stats
        .into_iter()
        .filter_map(|(server, (total, failed))| is_unstable_server(failed, total).then_some(server))
        .collect();

    let all_healthy_relays: Vec<RelayCandidate> = phase1_probes
        .iter()
        .filter_map(|probe| {
            if !is_relay_eligible(probe) {
                return None;
            }
            let proxy_map = direct_proxy_maps.get(&probe.node)?;
            let server = proxy_map
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let country = probe
                .exit_ip
                .as_ref()
                .and_then(|ip| ip.country.clone())
                .or_else(|| relay::infer_country_from_name(&probe.node).map(str::to_owned));
            let latency_ms = relay_latency_ms(probe);
            Some(RelayCandidate {
                name: probe.node.clone(),
                server,
                country,
                latency_ms,
                speed: probe.speed.clone(),
                plain_ss: relay::is_plain_ss_proxy(proxy_map),
                clean_exit: probe.candidate,
            })
        })
        .collect();

    let filtered_relays: Vec<RelayCandidate> = all_healthy_relays
        .iter()
        .filter(|candidate| {
            let server_key = candidate.server.trim().to_ascii_lowercase();
            server_key.is_empty() || !failed_servers.contains(&server_key)
        })
        .cloned()
        .collect();

    let healthy_relays = if filtered_relays.is_empty() {
        all_healthy_relays
    } else {
        filtered_relays
    };

    if healthy_relays.is_empty() {
        return Ok(());
    }

    let mut zone_pools: HashMap<RelayZone, Vec<String>> = HashMap::new();
    let mut rescue_meta: HashMap<String, (String, String, String, RelayZone)> = HashMap::new();
    let mut primary_relay_names = HashSet::new();
    let mut phase2_proxies = Vec::new();
    let mut phase2_targets = BTreeMap::new();

    for target in rescue_targets {
        let zone = relay::target_zone_for_node(&target, None);
        let pool_relays = zone_pools
            .entry(zone)
            .or_insert_with(|| relay::select_relays_for_zone(&healthy_relays, zone, relay::MAX_POOL_RELAYS));
        let Some(primary_relay) = pool_relays.first().cloned() else {
            continue;
        };
        let Some(source_map) = direct_proxy_maps.get(&target) else {
            continue;
        };

        if primary_relay_names.insert(primary_relay.clone())
            && let Some(relay_map) = direct_proxy_maps.get(&primary_relay)
        {
            phase2_proxies.push(Value::Mapping(relay_map.clone()));
        }

        let clone_name = format!("{target}{}", relay::RELAY_SUFFIX);
        let mut cloned_map = source_map.clone();
        cloned_map.insert(key("name"), key(&clone_name));
        cloned_map.insert(key("dialer-proxy"), key(&primary_relay));
        phase2_proxies.push(Value::Mapping(cloned_map));
        phase2_targets.insert(clone_name.clone(), None);
        rescue_meta.insert(clone_name, (target, primary_relay, zone.group_name().to_owned(), zone));
    }

    if phase2_targets.is_empty() {
        return Ok(());
    }

    let relay_pools: Vec<RelayPool> = [
        RelayZone::EastAsia,
        RelayZone::Europe,
        RelayZone::NorthAmerica,
        RelayZone::Global,
    ]
    .into_iter()
    .filter_map(|zone| {
        let relays = zone_pools.get(&zone)?.clone();
        (!relays.is_empty()).then(|| RelayPool {
            group: zone.group_name().to_owned(),
            relays,
        })
    })
    .collect();

    {
        let mut state = lock_scan();
        state.relay_pools = relay_pools;
        state.phase = ScanPhase::RelayRescue;
    }

    let mut phase2_runtime = Mapping::new();
    for field in [
        "dns",
        "hosts",
        "global-client-fingerprint",
        "ipv6",
        "interface-name",
        "tcp-concurrent",
    ] {
        if let Some(value) = runtime.get(field) {
            phase2_runtime.insert(key(field), value.clone());
        }
    }
    phase2_runtime.insert(key("proxies"), Value::Sequence(phase2_proxies));
    phase2_runtime.insert(key("proxy-groups"), Value::Sequence(Vec::new()));

    let relay_speed_limit = speed_limit.map(|limit| limit.min(1024 * 1024));
    let meta_phase2a = rescue_meta.clone();
    let phase2a_probes = run_mihomo_probe_pass(
        phase2_runtime.clone(),
        phase2_targets,
        timeout,
        with_exit_ip,
        relay_speed_limit,
        RELAY_CONCURRENCY,
        false,
        move |probe| {
            if !probe.candidate {
                return;
            }
            let mut rescued = probe.clone();
            rescued.relay = meta_phase2a
                .get(&rescued.node)
                .map(|(original_node, via, group, _)| RelayMeta {
                    original_node: original_node.clone(),
                    via: via.clone(),
                    group: group.clone(),
                });
            let mut state = lock_scan();
            if !state.nodes.contains(&rescued.node) {
                state.nodes.push(rescued.node.clone());
            }
            if let Some(existing) = state.probes.iter_mut().find(|item| item.node == rescued.node) {
                *existing = rescued;
            } else {
                state.probes.push(rescued);
            }
        },
    )
    .await?;

    // Phase 2b: retry transport-failed targets through the zone's backup relay (pool[1])
    // using a separate `-备` fallback pool that excludes the incompatible primary relay.
    let mut backup_relay_names = HashSet::new();
    let mut phase2b_proxies = Vec::new();
    let mut phase2b_targets = BTreeMap::new();
    let mut backup_meta: HashMap<String, (String, String, String)> = HashMap::new();
    let mut used_backup_zones = HashSet::new();

    for probe in phase2a_probes {
        if probe.candidate
            || (!is_transport_failure(probe.google.as_ref()) && !is_transport_failure(probe.github.as_ref()))
        {
            continue;
        }
        let Some((original_node, _, _, zone)) = rescue_meta.get(&probe.node) else {
            continue;
        };
        let Some(pool_relays) = zone_pools.get(zone) else {
            continue;
        };
        let Some(backup_relay) = pool_relays.get(1).cloned() else {
            continue;
        };
        let Some(source_map) = direct_proxy_maps.get(original_node) else {
            continue;
        };

        if backup_relay_names.insert(backup_relay.clone())
            && let Some(relay_map) = direct_proxy_maps.get(&backup_relay)
        {
            phase2b_proxies.push(Value::Mapping(relay_map.clone()));
        }

        let backup_group = zone.backup_group_name();
        let mut cloned_map = source_map.clone();
        cloned_map.insert(key("name"), key(&probe.node));
        cloned_map.insert(key("dialer-proxy"), key(&backup_relay));
        phase2b_proxies.push(Value::Mapping(cloned_map));
        phase2b_targets.insert(probe.node.clone(), None);
        backup_meta.insert(probe.node, (original_node.clone(), backup_relay, backup_group));
        used_backup_zones.insert(*zone);
    }

    if !phase2b_targets.is_empty() {
        let backup_pools: Vec<RelayPool> = [
            RelayZone::EastAsia,
            RelayZone::Europe,
            RelayZone::NorthAmerica,
            RelayZone::Global,
        ]
        .into_iter()
        .filter(|zone| used_backup_zones.contains(zone))
        .filter_map(|zone| {
            let relays = zone_pools.get(&zone)?;
            (relays.len() >= 2).then(|| RelayPool {
                group: zone.backup_group_name(),
                relays: relays[1..].to_vec(),
            })
        })
        .collect();
        if !backup_pools.is_empty() {
            lock_scan().relay_pools.extend(backup_pools);
        }

        phase2_runtime.insert(key("proxies"), Value::Sequence(phase2b_proxies));
        run_mihomo_probe_pass(
            phase2_runtime,
            phase2b_targets,
            timeout,
            with_exit_ip,
            relay_speed_limit,
            RELAY_CONCURRENCY,
            false,
            move |probe| {
                if !probe.candidate {
                    return;
                }
                let mut rescued = probe.clone();
                rescued.relay = backup_meta
                    .get(&rescued.node)
                    .map(|(original_node, via, group)| RelayMeta {
                        original_node: original_node.clone(),
                        via: via.clone(),
                        group: group.clone(),
                    });
                let mut state = lock_scan();
                if !state.nodes.contains(&rescued.node) {
                    state.nodes.push(rescued.node.clone());
                }
                if let Some(existing) = state.probes.iter_mut().find(|item| item.node == rescued.node) {
                    *existing = rescued;
                } else {
                    state.probes.push(rescued);
                }
            },
        )
        .await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_synthesized_relays_removes_clones_and_prunes_dangling_group_refs() {
        let mut config: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - {name: HKG G, type: ss, server: hk.example.com, port: 443}
  - {name: 荷兰, type: ss, server: nl.example.com, port: 443}
  - {name: '荷兰 [中转]', type: ss, server: nl.example.com, port: 443, dialer-proxy: '🔁 中转-欧洲'}
proxy-groups:
  - {name: 🌟 纯净节点, type: select, proxies: [HKG G, '荷兰 [中转]']}
  - {name: 多国, type: select, proxies: ['荷兰 [中转]']}
  - {name: '🔁 中转-欧洲', type: fallback, proxies: [HKG G]}
  - {name: Linux.do, type: select, proxies: [HKG G, '荷兰 [中转]']}
  - {name: EmptyAfterStrip, type: select, proxies: ['荷兰 [中转]']}
",
        )
        .unwrap();

        let clones = HashSet::from(["荷兰 [中转]".to_owned()]);
        strip_synthesized_relays(&mut config, &clones);

        let proxies = config["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 2);
        assert!(proxies.iter().all(|p| p["name"] != key("荷兰 [中转]")));

        let groups = config["proxy-groups"].as_sequence().unwrap();
        let names: Vec<_> = groups.iter().filter_map(|g| g["name"].as_str()).collect();
        assert_eq!(names, vec!["Linux.do", "EmptyAfterStrip"]);
        assert_eq!(groups[0]["proxies"], Value::Sequence(vec![key("HKG G")]));
        assert_eq!(groups[1]["proxies"], Value::Sequence(vec![key("REJECT")]));
    }

    #[test]
    fn unstable_server_requires_majority_transport_failures() {
        assert!(is_unstable_server(7, 8));
        assert!(is_unstable_server(2, 3));
        assert!(!is_unstable_server(1, 2));
        assert!(!is_unstable_server(1, 3));
    }

    #[test]
    fn relay_eligibility_accepts_ip_blocked_fast_nodes_and_rejects_transport_or_cn_failures() {
        let make_outcome = |status: ProbeStatus| Outcome {
            status,
            reason: status.reason().to_owned(),
            http_code: Some(200),
            final_url: String::new(),
            header_ms: Some(60),
            total_ms: 120,
            sample_bytes: 0,
            chain: Vec::new(),
            observed_hk_domain: false,
            observed_cn_domain: false,
            error: None,
        };
        let make_probe = |candidate: bool, google: ProbeStatus, github: ProbeStatus| NodeProbe {
            node: "n".into(),
            candidate,
            google: Some(make_outcome(google)),
            github: Some(make_outcome(github)),
            exit_ip: None,
            speed: None,
            relay: None,
            rank_key_ms: Some(60),
        };

        assert!(is_relay_eligible(&make_probe(
            true,
            ProbeStatus::GoogleOk,
            ProbeStatus::GithubOk
        )));
        assert!(is_relay_eligible(&make_probe(
            false,
            ProbeStatus::CaptchaOrRateLimit,
            ProbeStatus::GithubOk
        )));
        assert!(is_relay_eligible(&make_probe(
            false,
            ProbeStatus::Blocked,
            ProbeStatus::GithubOk
        )));
        assert!(!is_relay_eligible(&make_probe(
            false,
            ProbeStatus::Timeout,
            ProbeStatus::GithubOk
        )));
        assert!(!is_relay_eligible(&make_probe(
            false,
            ProbeStatus::TlsError,
            ProbeStatus::GithubOk
        )));
        assert!(!is_relay_eligible(&make_probe(
            false,
            ProbeStatus::CnRedirect,
            ProbeStatus::GithubOk
        )));
        assert!(!is_relay_eligible(&make_probe(
            false,
            ProbeStatus::GoogleOk,
            ProbeStatus::NetworkError
        )));
    }

    #[test]
    fn relay_latency_ms_uses_dual_headers_and_body_time_when_speed_is_off() {
        let make_outcome = |status: ProbeStatus, header_ms: u64, total_ms: u64| Outcome {
            status,
            reason: status.reason().to_owned(),
            http_code: Some(200),
            final_url: String::new(),
            header_ms: Some(header_ms),
            total_ms,
            sample_bytes: 0,
            chain: Vec::new(),
            observed_hk_domain: false,
            observed_cn_domain: false,
            error: None,
        };
        let no_speed = NodeProbe {
            node: "n".into(),
            candidate: true,
            google: Some(make_outcome(ProbeStatus::GoogleOk, 100, 300)),
            github: Some(make_outcome(ProbeStatus::GithubOk, 200, 600)),
            exit_ip: None,
            speed: None,
            relay: None,
            rank_key_ms: Some(100),
        };
        // avg header = (100 + 200)/2 = 150; avg body = (200 + 400)/2 = 300; half = 150 => 300
        assert_eq!(relay_latency_ms(&no_speed), 300);

        let with_speed = NodeProbe {
            speed: Some(clash_verge_nodecheck::SpeedResult::default()),
            ..no_speed
        };
        assert_eq!(relay_latency_ms(&with_speed), 150);
    }
}
