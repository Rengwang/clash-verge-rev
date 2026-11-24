use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_nodecheck::NodeProbe;
use md5::{Digest as _, Md5};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};
use tauri_plugin_mihomo::models::{ProxyType, VehicleType};
use tauri_plugin_shell::ShellExt as _;
use tokio::{fs, net::TcpStream, process::Command};

use super::{METADATA, exact_name, key};
use crate::config::{Config, profiles::PROFILE_WRITE_LOCK};
use crate::core::handle::Handle;
use crate::utils::{dirs, yaml_emitter};

const CONCURRENCY: usize = 8;
const START_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Default, Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshot {
    pub running: bool,
    pub profile_uid: Option<String>,
    pub nodes: Vec<String>,
    pub started_at: u64,
    pub probes: Vec<NodeProbe>,
    pub error: Option<String>,
}

static SCAN: Mutex<ScanSnapshot> = Mutex::new(ScanSnapshot {
    running: false,
    profile_uid: None,
    nodes: Vec::new(),
    started_at: 0,
    probes: Vec::new(),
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

pub async fn start_scan(timeout_ms: u64, with_exit_ip: bool, speed_limit: Option<u64>) -> Result<()> {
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
    let config = runtime_mapping().await?;
    let targets: BTreeMap<_, _> = available_nodes(&config).await?.into_iter().collect();
    if targets.is_empty() {
        bail!("当前订阅没有可检测的节点");
    }
    *lock_scan() = ScanSnapshot {
        running: true,
        nodes: targets.keys().cloned().collect(),
        profile_uid: Some(profile_uid),
        started_at: UNIX_EPOCH.elapsed().unwrap_or_default().as_millis() as u64,
        ..ScanSnapshot::default()
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(2000, 120_000));
    tokio::spawn(async move {
        let task = tokio::spawn(run_scan(config, targets, timeout, with_exit_ip, speed_limit));
        let outcome = match task.await {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        let mut state = lock_scan();
        state.running = false;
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

async fn run_scan(
    runtime: Mapping,
    targets: BTreeMap<String, Option<String>>,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
) -> Result<()> {
    let ports = reserve_ports(targets.len())?;
    let scratch = tempfile::Builder::new().prefix("clash-nodecheck-").tempdir()?;
    let mut config = test_config(runtime, &targets, &ports);
    let root = dirs::app_home_dir()?;
    stage_providers(&mut config, &root, scratch.path()).await?;
    for asset in crate::core::runtime_bundle::GEO_ASSETS {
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
    fs::write(&file, yaml_emitter::to_mihomo_config_string(&config)?).await?;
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
            probes = clash_verge_nodecheck::check_nodes(endpoints, CONCURRENCY, timeout, with_exit_ip, speed_limit, |probe| {
                lock_scan().probes.push(probe.clone());
            }) => probes,
            () = shutdown_requested() => bail!("应用即将退出"),
        };
        if probes.len() != count {
            bail!("部分节点检测未完成");
        }
        Ok(())
    }.await;
    let cleanup = core.kill().await;
    outcome?;
    cleanup.context("停止检测内核失败")?;
    Ok(())
}
