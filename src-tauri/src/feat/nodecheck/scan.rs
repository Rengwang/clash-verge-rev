use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_logging::{Type, logging};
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

const CONCURRENCY: usize = 4;
const RELAY_CONCURRENCY: usize = 2;
const PHASE1_PACING: Duration = Duration::from_millis(80);
const RELAY_PACING: Duration = Duration::from_millis(250);
const MAX_EFFECTIVE_RELAY_TIERS: usize = 2;
const RELAY_BREAKER_DISTINCT_SERVERS: usize = 3;
const RELAY_BREAKER_TOTAL_FAILURES: usize = 4;
const MIN_BODY_SAMPLE_BYTES: usize = 8192;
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
        || (probe
            .github
            .as_ref()
            .is_some_and(|o| o.status == ProbeStatus::GithubOk)
            && is_relay_transport_healthy(probe.google.as_ref()))
}

fn relay_probe_timeout(direct_timeout: Duration) -> Duration {
    direct_timeout
        .saturating_mul(2)
        .clamp(Duration::from_secs(10), Duration::from_secs(20))
}

#[derive(Default)]
struct RelayBreakerState {
    any_reachable: bool,
    failed_servers: HashSet<String>,
    total_failures: usize,
    tripped: bool,
}

#[derive(Default)]
struct RelayBreaker {
    relays: HashMap<String, RelayBreakerState>,
}

impl RelayBreaker {
    fn record(&mut self, relay: &str, target_server: &str, probe: &NodeProbe) {
        let entry = self.relays.entry(relay.to_owned()).or_default();
        if probe.candidate
            || is_relay_transport_healthy(probe.google.as_ref())
            || is_relay_transport_healthy(probe.github.as_ref())
        {
            entry.any_reachable = true;
            return;
        }
        if is_transport_failure(probe.google.as_ref()) || is_transport_failure(probe.github.as_ref()) {
            entry.total_failures += 1;
            let server_key = target_server.trim().to_ascii_lowercase();
            if !server_key.is_empty() {
                entry.failed_servers.insert(server_key);
            }
            if !entry.any_reachable
                && (entry.failed_servers.len() >= RELAY_BREAKER_DISTINCT_SERVERS
                    || entry.total_failures >= RELAY_BREAKER_TOTAL_FAILURES)
            {
                entry.tripped = true;
            }
        }
    }

    fn is_tripped(&self, relay: &str) -> bool {
        self.relays.get(relay).is_some_and(|entry| entry.tripped)
    }

    fn tripped_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .relays
            .iter()
            .filter_map(|(name, state)| state.tripped.then_some(name.clone()))
            .collect();
        names.sort();
        names
    }
}

fn prune_tripped_relays(pools: &mut [RelayPool], tripped: &HashSet<String>) {
    for pool in pools {
        let filtered: Vec<String> = pool
            .relays
            .iter()
            .filter(|name| !tripped.contains(name.as_str()))
            .cloned()
            .collect();
        if !filtered.is_empty() {
            pool.relays = filtered;
        }
    }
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
        .filter(|o| o.sample_bytes >= MIN_BODY_SAMPLE_BYTES)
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

#[allow(clippy::too_many_arguments)]
async fn run_mihomo_probe_pass<F, S>(
    runtime: Mapping,
    targets: BTreeMap<String, Option<String>>,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
    concurrency: usize,
    pacing: Duration,
    should_stage_providers: bool,
    allow_partial: bool,
    should_skip: S,
    on_done: F,
) -> Result<Vec<NodeProbe>>
where
    F: Fn(&NodeProbe) + Send + Sync + 'static,
    S: Fn(&str) -> bool + Send + Sync + 'static,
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
            probes = clash_verge_nodecheck::check_nodes_controlled(
                endpoints,
                concurrency,
                pacing,
                timeout,
                with_exit_ip,
                speed_limit,
                should_skip,
                on_done,
            ) => probes,
            () = shutdown_requested() => bail!("应用即将退出"),
        };
        if !allow_partial && probes.len() != count {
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
        PHASE1_PACING,
        true,
        false,
        |_| false,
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
    for target in &rescue_targets {
        let zone = relay::target_zone_for_node(target, None);
        zone_pools
            .entry(zone)
            .or_insert_with(|| relay::select_relays_for_zone(&healthy_relays, zone, relay::MAX_POOL_RELAYS));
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

    if relay_pools.is_empty() {
        return Ok(());
    }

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
    phase2_runtime.insert(key("proxy-groups"), Value::Sequence(Vec::new()));

    let relay_timeout = relay_probe_timeout(timeout);
    let relay_speed_limit = speed_limit.map(|limit| limit.min(1024 * 1024));
    let mut remaining_targets = rescue_targets;
    let mut globally_tripped: HashSet<String> = HashSet::new();
    let mut effective_tiers: usize = 0;

    for tier in 0..relay::MAX_POOL_RELAYS {
        if remaining_targets.is_empty() || effective_tiers >= MAX_EFFECTIVE_RELAY_TIERS {
            break;
        }

        let mut tier_relay_names = HashSet::new();
        let mut tier_proxies = Vec::new();
        let mut tier_targets = BTreeMap::new();
        let mut tier_meta: HashMap<String, (String, String, String, String, RelayZone)> = HashMap::new();
        let mut used_zones = HashSet::new();

        for target in &remaining_targets {
            let zone = relay::target_zone_for_node(target, None);
            let Some(pool_relays) = zone_pools.get(&zone) else {
                continue;
            };
            let Some(relay_name) = pool_relays.get(tier).cloned() else {
                continue;
            };
            let Some(source_map) = direct_proxy_maps.get(target) else {
                continue;
            };
            let Some(relay_map) = direct_proxy_maps.get(&relay_name) else {
                continue;
            };
            if tier_relay_names.insert(relay_name.clone()) {
                tier_proxies.push(Value::Mapping(relay_map.clone()));
            }
            let target_server = source_map
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let clone_name = format!("{target}{}", relay::RELAY_SUFFIX);
            let group_name = zone.tier_group_name(tier);
            let mut cloned_map = source_map.clone();
            cloned_map.insert(key("name"), key(&clone_name));
            cloned_map.insert(key("dialer-proxy"), key(&relay_name));
            tier_proxies.push(Value::Mapping(cloned_map));
            tier_targets.insert(clone_name.clone(), None);
            tier_meta.insert(clone_name, (target.clone(), target_server, relay_name, group_name, zone));
            used_zones.insert(zone);
        }

        if tier_targets.is_empty() {
            break;
        }

        if tier > 0 {
            let tier_pools: Vec<RelayPool> = [
                RelayZone::EastAsia,
                RelayZone::Europe,
                RelayZone::NorthAmerica,
                RelayZone::Global,
            ]
            .into_iter()
            .filter(|zone| used_zones.contains(zone))
            .filter_map(|zone| {
                let relays = zone_pools.get(&zone)?;
                (relays.len() > tier).then(|| RelayPool {
                    group: zone.tier_group_name(tier),
                    relays: relays[tier..].to_vec(),
                })
            })
            .collect();
            if !tier_pools.is_empty() {
                lock_scan().relay_pools.extend(tier_pools);
            }
        }

        phase2_runtime.insert(key("proxies"), Value::Sequence(tier_proxies));
        let planned_targets: HashMap<String, String> = tier_meta
            .iter()
            .map(|(clone_name, (orig, _, _, _, _))| (clone_name.clone(), orig.clone()))
            .collect();
        let meta_arc = Arc::new(tier_meta);
        let meta_for_skip = meta_arc.clone();
        let meta_for_done = meta_arc;
        let breaker = Arc::new(Mutex::new(RelayBreaker::default()));
        let breaker_for_skip = breaker.clone();
        let breaker_for_done = breaker.clone();

        let tier_probes = run_mihomo_probe_pass(
            phase2_runtime.clone(),
            tier_targets,
            relay_timeout,
            with_exit_ip,
            relay_speed_limit,
            RELAY_CONCURRENCY,
            RELAY_PACING,
            false,
            true,
            move |clone_name| {
                let Some((_, _, relay_name, _, _)) = meta_for_skip.get(clone_name) else {
                    return false;
                };
                breaker_for_skip
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_tripped(relay_name)
            },
            move |probe| {
                if let Some((original_node, target_server, relay_name, group_name, _)) = meta_for_done.get(&probe.node)
                {
                    breaker_for_done
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .record(relay_name, target_server, probe);
                    if !probe.candidate {
                        return;
                    }
                    let mut rescued = probe.clone();
                    rescued.relay = Some(RelayMeta {
                        original_node: original_node.clone(),
                        via: relay_name.clone(),
                        group: group_name.clone(),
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
                }
            },
        )
        .await?;

        let mut probed_clones = HashSet::new();
        let mut next_remaining = Vec::new();
        let mut rescued_count = 0usize;
        let mut timeout_count = 0usize;
        let mut net_err_count = 0usize;
        let mut blocked_count = 0usize;

        for probe in &tier_probes {
            probed_clones.insert(probe.node.as_str());
            if probe.candidate {
                rescued_count += 1;
                continue;
            }
            let g_status = probe.google.as_ref().map(|o| o.status);
            let gh_status = probe.github.as_ref().map(|o| o.status);
            if matches!(g_status, Some(ProbeStatus::Timeout)) || matches!(gh_status, Some(ProbeStatus::Timeout)) {
                timeout_count += 1;
            } else if is_transport_failure(probe.google.as_ref()) || is_transport_failure(probe.github.as_ref()) {
                net_err_count += 1;
            } else {
                blocked_count += 1;
            }
            if (is_transport_failure(probe.google.as_ref()) || is_transport_failure(probe.github.as_ref()))
                && let Some(orig) = planned_targets.get(&probe.node)
            {
                next_remaining.push(orig.clone());
            }
        }

        let mut skipped_count = 0usize;
        for (clone_name, orig) in &planned_targets {
            if !probed_clones.contains(clone_name.as_str()) {
                skipped_count += 1;
                next_remaining.push(orig.clone());
            }
        }
        next_remaining.sort();
        next_remaining.dedup();

        let tripped = breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tripped_names();
        let all_tripped = !tier_relay_names.is_empty() && tier_relay_names.iter().all(|name| tripped.contains(name));
        globally_tripped.extend(tripped.iter().cloned());
        if !all_tripped || rescued_count > 0 {
            effective_tiers += 1;
        }
        logging!(
            info,
            Type::Network,
            "nodecheck relay tier {}: attempted={}, skipped={}, rescued={}, timeout={}, network_or_tls={}, blocked_or_other={}, timeout_ms={}, effective_tiers={}, tripped={:?}",
            tier,
            tier_probes.len(),
            skipped_count,
            rescued_count,
            timeout_count,
            net_err_count,
            blocked_count,
            relay_timeout.as_millis(),
            effective_tiers,
            tripped
        );

        remaining_targets = next_remaining;
    }

    if !globally_tripped.is_empty() {
        prune_tripped_relays(&mut lock_scan().relay_pools, &globally_tripped);

        let mut recheck_proxies = Vec::new();
        let mut recheck_targets = BTreeMap::new();
        let mut tripped_list: Vec<&String> = globally_tripped.iter().collect();
        tripped_list.sort();
        for name in tripped_list {
            if let Some(proxy_map) = direct_proxy_maps.get(name) {
                recheck_proxies.push(Value::Mapping(proxy_map.clone()));
                recheck_targets.insert(name.clone(), None);
            }
        }
        if !recheck_targets.is_empty() {
            phase2_runtime.insert(key("proxies"), Value::Sequence(recheck_proxies));
            match run_mihomo_probe_pass(
                phase2_runtime,
                recheck_targets,
                timeout,
                with_exit_ip,
                None,
                1,
                PHASE1_PACING,
                false,
                false,
                |_| false,
                |_| {},
            )
            .await
            {
                Ok(recheck_probes) => {
                    for probe in recheck_probes {
                        if !probe.candidate {
                            logging!(
                                warn,
                                Type::Network,
                                "nodecheck post-relay recheck: tripped relay '{}' is now unreachable, demoting from candidates",
                                probe.node
                            );
                            let mut state = lock_scan();
                            if let Some(existing) = state.probes.iter_mut().find(|item| item.node == probe.node) {
                                *existing = probe;
                            }
                        }
                    }
                }
                Err(error) => {
                    logging!(warn, Type::Network, "nodecheck post-relay recheck failed: {error:#}");
                }
            }
        }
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
            ProbeStatus::Blocked,
            ProbeStatus::Blocked
        )));
        assert!(!is_relay_eligible(&make_probe(
            false,
            ProbeStatus::CaptchaOrRateLimit,
            ProbeStatus::Blocked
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
        let make_outcome = |status: ProbeStatus, header_ms: u64, total_ms: u64, sample_bytes: usize| Outcome {
            status,
            reason: status.reason().to_owned(),
            http_code: Some(200),
            final_url: String::new(),
            header_ms: Some(header_ms),
            total_ms,
            sample_bytes,
            chain: Vec::new(),
            observed_hk_domain: false,
            observed_cn_domain: false,
            error: None,
        };
        let no_speed = NodeProbe {
            node: "n".into(),
            candidate: true,
            google: Some(make_outcome(ProbeStatus::GoogleOk, 100, 300, 32768)),
            github: Some(make_outcome(ProbeStatus::GithubOk, 200, 600, 32768)),
            exit_ip: None,
            speed: None,
            relay: None,
            rank_key_ms: Some(100),
        };
        // avg header = (100 + 200)/2 = 150; avg body = (200 + 400)/2 = 300; half = 150 => 300
        assert_eq!(relay_latency_ms(&no_speed), 300);

        let tiny_error_body = NodeProbe {
            google: Some(make_outcome(ProbeStatus::CaptchaOrRateLimit, 100, 110, 1024)),
            github: Some(make_outcome(ProbeStatus::GithubOk, 200, 600, 32768)),
            ..no_speed.clone()
        };
        // avg header = 150; only GitHub body (400ms) counts; half = 200 => 350
        assert_eq!(relay_latency_ms(&tiny_error_body), 350);

        let with_speed = NodeProbe {
            speed: Some(clash_verge_nodecheck::SpeedResult::default()),
            ..no_speed
        };
        assert_eq!(relay_latency_ms(&with_speed), 150);
    }

    #[test]
    fn relay_probe_timeout_relaxes_dual_hop_within_bounds() {
        assert_eq!(relay_probe_timeout(Duration::from_secs(4)), Duration::from_secs(10));
        assert_eq!(relay_probe_timeout(Duration::from_secs(5)), Duration::from_secs(10));
        assert_eq!(relay_probe_timeout(Duration::from_secs(8)), Duration::from_secs(16));
        assert_eq!(relay_probe_timeout(Duration::from_secs(15)), Duration::from_secs(20));
    }

    #[test]
    fn relay_breaker_trips_only_when_no_target_is_reachable() {
        let make_probe = |status: ProbeStatus| NodeProbe {
            node: "target [中转]".into(),
            candidate: status == ProbeStatus::GoogleOk,
            google: Some(Outcome {
                status,
                reason: status.reason().to_owned(),
                http_code: None,
                final_url: String::new(),
                header_ms: None,
                total_ms: 1000,
                sample_bytes: 0,
                chain: Vec::new(),
                observed_hk_domain: false,
                observed_cn_domain: false,
                error: None,
            }),
            github: Some(Outcome {
                status,
                reason: status.reason().to_owned(),
                http_code: None,
                final_url: String::new(),
                header_ms: None,
                total_ms: 1000,
                sample_bytes: 0,
                chain: Vec::new(),
                observed_hk_domain: false,
                observed_cn_domain: false,
                error: None,
            }),
            exit_ip: None,
            speed: None,
            relay: None,
            rank_key_ms: None,
        };

        let mut breaker = RelayBreaker::default();
        breaker.record("bad-relay", "s1.example.com", &make_probe(ProbeStatus::Timeout));
        breaker.record("bad-relay", "s2.example.com", &make_probe(ProbeStatus::NetworkError));
        assert!(!breaker.is_tripped("bad-relay"));
        breaker.record("bad-relay", "s3.example.com", &make_probe(ProbeStatus::Timeout));
        assert!(breaker.is_tripped("bad-relay"));

        let mut healthy_breaker = RelayBreaker::default();
        healthy_breaker.record("good-relay", "s1.example.com", &make_probe(ProbeStatus::GoogleOk));
        for srv in ["s2.example.com", "s3.example.com", "s4.example.com", "s5.example.com", "s6.example.com"] {
            healthy_breaker.record("good-relay", srv, &make_probe(ProbeStatus::Timeout));
        }
        assert!(!healthy_breaker.is_tripped("good-relay"));
    }

    #[test]
    fn prune_tripped_relays_removes_broken_hubs_but_preserves_non_empty_fallback() {
        let mut pools = vec![
            RelayPool {
                group: "🔁 中转-亚太".into(),
                relays: vec!["bad-1".into(), "good-1".into(), "bad-2".into(), "good-2".into()],
            },
            RelayPool {
                group: "🔁 中转-欧洲".into(),
                relays: vec!["bad-1".into(), "bad-2".into()],
            },
        ];
        let tripped = HashSet::from(["bad-1".to_owned(), "bad-2".to_owned()]);
        prune_tripped_relays(&mut pools, &tripped);
        assert_eq!(pools[0].relays, vec!["good-1", "good-2"]);
        assert_eq!(pools[1].relays, vec!["bad-1", "bad-2"]);
    }
}
