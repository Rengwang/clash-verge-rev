//! Per-node Google / GitHub reachability and exit-region probing.
//!
//! Every node is probed through its own loopback entry (a mihomo `listener` bound to that node),
//! so the requests never touch the user's selected route. Redirect chains, HTTP status and a
//! bounded body sample classify reachability and detect Google redirects to `google.com.hk`.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use reqwest::{redirect::Policy, Client, Proxy};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const GOOGLE_URL: &str = "https://www.google.com/";
pub const GITHUB_URL: &str = "https://github.com/";
pub const IP_URL: &str = "https://ipwho.is/?fields=success,message,ip,country_code,country,connection";
const SAMPLE_LIMIT: usize = 32 * 1024;
const MAX_REDIRECTS: usize = 8;
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

/// A single classified observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProbeStatus {
    GoogleOk,
    GithubOk,
    HkRedirect,
    CnRedirect,
    CaptchaOrRateLimit,
    Blocked,
    Consent,
    Login,
    JsRequired,
    RegionalDomain,
    UnexpectedRedirect,
    HttpError,
    RedirectError,
    TlsError,
    Timeout,
    NetworkError,
    Unknown,
}

impl ProbeStatus {
    /// Human readable explanation, shown verbatim in the UI report.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::GoogleOk => "Google 正常响应",
            Self::GithubOk => "GitHub 正常响应",
            Self::HkRedirect => "跳转到香港域名",
            Self::CnRedirect => "跳转到中国域名",
            Self::CaptchaOrRateLimit => "验证码 / 限流",
            Self::Blocked => "拒绝访问",
            Self::Consent => "需要同意条款",
            Self::Login => "需要登录",
            Self::JsRequired => "需要浏览器 JavaScript",
            Self::RegionalDomain => "其他地区域名，地区未验证",
            Self::UnexpectedRedirect => "非预期跳转",
            Self::HttpError => "HTTP 错误",
            Self::RedirectError => "重定向异常",
            Self::TlsError => "TLS 证书 / 握手失败",
            Self::Timeout => "检测超时",
            Self::NetworkError => "网络 / 代理请求失败",
            Self::Unknown => "证据不足，无法判定",
        }
    }
}

/// One redirect hop.
#[derive(Clone, Debug, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    pub url: String,
    pub http_code: u16,
    pub location: Option<String>,
}

/// The classified result of one URL walked from one node.
#[derive(Clone, Debug, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub status: ProbeStatus,
    pub reason: String,
    pub http_code: Option<u16>,
    pub final_url: String,
    pub header_ms: Option<u64>,
    pub total_ms: u64,
    pub sample_bytes: usize,
    pub chain: Vec<Hop>,
    pub observed_hk_domain: bool,
    pub observed_cn_domain: bool,
    pub error: Option<String>,
}

/// Exit address as reported by a third party IP service.
#[derive(Clone, Debug, Default, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ExitIp {
    pub ip: Option<String>,
    pub country: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub error: Option<String>,
}

/// Measured download throughput through one node.
#[derive(Clone, Debug, Default, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SpeedResult {
    /// Megabytes per second (1 MB = 1024 × 1024 bytes).
    pub mbps: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub first_byte_ms: Option<u64>,
    pub error: Option<String>,
}

/// Relay metadata attached to a node rescued through a front-proxy chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RelayMeta {
    pub original_node: String,
    pub via: String,
    pub group: String,
}

/// Everything known about one node after a scan.
#[derive(Clone, Debug, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct NodeProbe {
    pub node: String,
    pub google: Option<Outcome>,
    pub github: Option<Outcome>,
    pub exit_ip: Option<ExitIp>,
    pub speed: Option<SpeedResult>,
    pub candidate: bool,
    /// Sort key for the latency ranking: Google header latency.
    pub rank_key_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayMeta>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    Google,
    GitHub,
}

impl Service {
    const fn target(self) -> &'static str {
        match self {
            Self::Google => GOOGLE_URL,
            Self::GitHub => GITHUB_URL,
        }
    }

    fn allows(self, host: &str) -> bool {
        match self {
            Self::Google => is_google_host(host),
            Self::GitHub => host == "github.com" || host == "www.github.com",
        }
    }
}

/// A client whose only route is the loopback entry bound to one node.
pub fn client_for_port(port: u16) -> anyhow::Result<Client> {
    let proxy = Proxy::all(format!("http://127.0.0.1:{port}"))?;
    Ok(Client::builder()
        .use_rustls_tls()
        .http1_only()
        .user_agent(USER_AGENT)
        .redirect(Policy::none())
        .tcp_keepalive(Duration::from_secs(30))
        .proxy(proxy)
        .build()?)
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or_default()
}

fn path_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|parsed| parsed.path().to_ascii_lowercase())
        .unwrap_or_default()
}

fn domain_is(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// True for `google.com`, `www.google.com`, `google.com.hk`, `google.co.jp`, ...
fn is_google_host(host: &str) -> bool {
    let rest = host
        .strip_prefix("google.")
        .or_else(|| host.split_once(".google.").map(|(_, tail)| tail));
    let Some(rest) = rest else {
        return false;
    };
    rest.split('.').all(|part| !part.is_empty() && part.len() <= 3)
}

/// True when the node name (or its measured exit) advertises Hong Kong.
///
/// Hong Kong nodes are not excluded any more: they land on `google.com.hk` legitimately, so the
/// caller uses this only to decide whether that redirect is expected.
pub fn looks_hong_kong(node: &str, exit_country: Option<&str>) -> bool {
    if let Some(country) = exit_country {
        return country == "HK";
    }
    let lowered = node.to_ascii_lowercase();
    lowered.contains("香港")
        || node.contains("🇭🇰")
        || lowered.contains("hong kong")
        || lowered.contains("hongkong")
        || lowered.contains("hong-kong")
        || lowered.contains("hong_kong")
        || lowered.contains("hkg")
        || lowered
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| token == "hk")
}

async fn read_sample(response: &mut reqwest::Response) -> (BytesMut, Option<String>) {
    let mut body = BytesMut::new();
    loop {
        if body.len() >= SAMPLE_LIMIT {
            break;
        }
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk[..chunk.len().min(SAMPLE_LIMIT - body.len())]),
            Ok(None) => break,
            Err(error) => return (body, Some(error.to_string())),
        }
    }
    (body, None)
}

/// Walk one URL from the given node entry and classify what came back.
async fn probe(client: &Client, service: Service, timeout: Duration) -> Outcome {
    let start = Instant::now();
    let mut chain: Vec<Hop> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut current = service.target().to_string();
    let mut header_ms = None;
    let mut status = ProbeStatus::Unknown;
    let mut error: Option<String> = None;
    let mut http_code: Option<u16> = None;
    let mut sample_bytes = 0usize;

    for hop in 0..=MAX_REDIRECTS {
        let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
            status = ProbeStatus::Timeout;
            error = Some("超过检测总时限".to_owned());
            break;
        };
        if remaining.is_zero() {
            status = ProbeStatus::Timeout;
            error = Some("超过检测总时限".to_owned());
            break;
        }
        seen.insert(current.clone());

        let request = client
            .get(&current)
            .timeout(remaining)
            .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache")
            .header("Connection", "close");

        let mut response = match request.send().await {
            Ok(response) => response,
            Err(failure) => {
                let text = failure.to_string();
                status = if failure.is_timeout() {
                    ProbeStatus::Timeout
                } else if text.to_ascii_lowercase().contains("certificate")
                    || text.to_ascii_lowercase().contains("tls")
                    || text.to_ascii_lowercase().contains("handshake")
                {
                    ProbeStatus::TlsError
                } else {
                    ProbeStatus::NetworkError
                };
                error = Some(text);
                break;
            }
        };

        let code = response.status().as_u16();
        http_code = Some(code);
        header_ms = Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        chain.push(Hop {
            url: current.clone(),
            http_code: code,
            location: location.clone(),
        });

        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = location else {
                status = ProbeStatus::RedirectError;
                error = Some("跳转响应缺少 Location".to_owned());
                break;
            };
            let Ok(base) = reqwest::Url::parse(&current) else {
                status = ProbeStatus::RedirectError;
                error = Some("当前 URL 无法解析".to_owned());
                break;
            };
            let Ok(next) = base.join(&location) else {
                status = ProbeStatus::RedirectError;
                error = Some("重定向目标无法解析".to_owned());
                break;
            };
            let next_url = next.to_string();
            let next_host = host_of(&next_url);
            if seen.contains(&next_url) || hop == MAX_REDIRECTS {
                status = ProbeStatus::RedirectError;
                error = Some("重定向循环或超过跳数上限".to_owned());
                break;
            }
            if next.scheme() != "https"
                || !next.username().is_empty()
                || next.password().is_some()
                || !service.allows(&next_host)
            {
                status = ProbeStatus::UnexpectedRedirect;
                error = Some("已记录跳转目标，未继续请求非预期地址".to_owned());
                break;
            }
            current = next_url;
            continue;
        }

        let (body, body_error) = read_sample(&mut response).await;
        sample_bytes = body.len();
        error = body_error;
        status = classify(
            service,
            &current,
            code,
            &body,
            response.headers(),
            &chain,
            error.is_some(),
        );
        break;
    }

    let observed_hk_domain = chain.iter().any(|hop| {
        domain_is(&host_of(&hop.url), "google.com.hk")
            || hop
                .location
                .as_deref()
                .is_some_and(|location| domain_is(&host_of(location), "google.com.hk"))
    });
    let observed_cn_domain = chain.iter().any(|hop| {
        domain_is(&host_of(&hop.url), "google.cn")
            || hop
                .location
                .as_deref()
                .is_some_and(|location| domain_is(&host_of(location), "google.cn"))
    });

    Outcome {
        status,
        reason: status.reason().to_owned(),
        http_code,
        final_url: current,
        header_ms,
        total_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        sample_bytes,
        chain,
        observed_hk_domain,
        observed_cn_domain,
        error,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify(
    service: Service,
    url: &str,
    code: u16,
    body: &[u8],
    headers: &reqwest::header::HeaderMap,
    chain: &[Hop],
    truncated: bool,
) -> ProbeStatus {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    let host = host_of(url);
    let path = path_of(url);
    let is_html = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("text/html"));

    if code == 429
        || (service == Service::Google && path.starts_with("/sorry"))
        || text.contains("our systems have detected unusual traffic")
        || text.contains("unusual traffic from your computer network")
        || text.contains("g-recaptcha")
        || text.contains("我们的系统检测到")
        || text.contains("异常流量")
    {
        return ProbeStatus::CaptchaOrRateLimit;
    }
    if matches!(code, 401 | 403 | 407 | 451) {
        return ProbeStatus::Blocked;
    }
    if !(200..300).contains(&code) {
        return ProbeStatus::HttpError;
    }

    match service {
        Service::Google => {
            if domain_is(&host, "consent.google.com") || text.contains("before you continue to google") {
                return ProbeStatus::Consent;
            }
            if domain_is(&host, "accounts.google.com") {
                return ProbeStatus::Login;
            }
            if text.contains("please enable javascript to use google search")
                || text.contains("enable javascript and cookies to continue")
            {
                return ProbeStatus::JsRequired;
            }
            if truncated || body.is_empty() || !is_html {
                return ProbeStatus::Unknown;
            }
            if chain.iter().any(|hop| domain_is(&host_of(&hop.url), "google.cn")) {
                return ProbeStatus::CnRedirect;
            }
            if chain.iter().any(|hop| domain_is(&host_of(&hop.url), "google.com.hk")) {
                return ProbeStatus::HkRedirect;
            }
            if (host == "google.com" || host == "www.google.com") && matches!(path.as_str(), "" | "/" | "/search") {
                return ProbeStatus::GoogleOk;
            }
            if is_google_host(&host) {
                return ProbeStatus::RegionalDomain;
            }
            ProbeStatus::UnexpectedRedirect
        }
        Service::GitHub => {
            if host != "github.com" && host != "www.github.com" {
                return ProbeStatus::UnexpectedRedirect;
            }
            if path.starts_with("/login") || path.starts_with("/session") {
                return ProbeStatus::Login;
            }
            if truncated || !is_html || !text.contains("github") {
                return ProbeStatus::Unknown;
            }
            ProbeStatus::GithubOk
        }
    }
}

async fn read_exit_ip(client: &Client, timeout: Duration) -> ExitIp {
    let mut result = ExitIp::default();
    let request = client.get(IP_URL).timeout(timeout).header("Accept", "application/json");
    let Ok(mut response) = request.send().await else {
        result.error = Some("IP 服务请求失败".to_owned());
        return result;
    };
    if response.status().as_u16() != 200 {
        result.error = Some(format!("IP 查询 HTTP {}", response.status().as_u16()));
        return result;
    }
    let (body, error) = read_sample(&mut response).await;
    if let Some(error) = error {
        result.error = Some(error);
        return result;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        result.error = Some("IP 服务返回非 JSON".to_owned());
        return result;
    };
    if value.get("success").and_then(serde_json::Value::as_bool) != Some(true) {
        result.error = Some("IP 服务未返回成功".to_owned());
        return result;
    }
    result.ip = value.get("ip").and_then(serde_json::Value::as_str).map(str::to_owned);
    result.country = value
        .get("country_code")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let connection = value.get("connection");
    result.asn = connection
        .and_then(|node| node.get("asn"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    result.org = connection
        .and_then(|node| node.get("org"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    result
}

/// Download endpoints used for the throughput probe, in fallback order.
/// The first one honours an exact byte budget; the second is a fixed 10 MB file.
fn speed_url(limit_bytes: u64) -> std::string::String {
    format!("https://speed.cloudflare.com/__down?bytes={limit_bytes}")
}

const SPEED_FALLBACK_URL: &str = "https://cachefly.cachefly.net/10mb.test";

/// Measure download throughput through one node, capped at `limit_bytes`.
async fn read_speed(client: &Client, limit_bytes: u64, timeout: Duration) -> SpeedResult {
    let mut result = SpeedResult::default();
    let limit_bytes = limit_bytes.clamp(256 * 1024, 64 * 1024 * 1024);

    for url in [speed_url(limit_bytes), SPEED_FALLBACK_URL.to_owned()] {
        let start = Instant::now();
        let request = client
            .get(&url)
            .timeout(timeout)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache");
        let Ok(mut response) = request.send().await else {
            result.error = Some("测速请求失败".to_owned());
            continue;
        };
        if !response.status().is_success() {
            result.error = Some(format!("测速 HTTP {}", response.status().as_u16()));
            continue;
        }

        let mut first_byte_ms = None;
        let mut bytes: u64 = 0;
        loop {
            if bytes >= limit_bytes || start.elapsed() >= timeout {
                break;
            }
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if first_byte_ms.is_none() {
                        first_byte_ms = Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                    bytes += (chunk.len() as u64).min(limit_bytes - bytes);
                }
                Ok(None) => break,
                Err(error) => {
                    if bytes == 0 {
                        result.error = Some(error.to_string());
                    }
                    break;
                }
            }
        }

        if bytes == 0 {
            continue;
        }
        let elapsed = start.elapsed().as_secs_f64().max(0.001);
        result.bytes = bytes;
        result.elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        result.first_byte_ms = first_byte_ms;
        result.mbps = (bytes as f64 / (1024.0 * 1024.0)) / elapsed;
        result.error = None;
        return result;
    }

    result
}

/// Probe one node: Google, GitHub, its exit address and optional download speed.
pub async fn probe_node(
    node: &str,
    port: u16,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
) -> NodeProbe {
    let mut probe_result = NodeProbe {
        node: node.to_owned(),
        google: None,
        github: None,
        exit_ip: None,
        speed: None,
        candidate: false,
        rank_key_ms: None,
        relay: None,
    };

    let Ok(client) = client_for_port(port) else {
        let failure = Outcome {
            status: ProbeStatus::NetworkError,
            reason: ProbeStatus::NetworkError.reason().to_owned(),
            http_code: None,
            final_url: String::new(),
            header_ms: None,
            total_ms: 0,
            sample_bytes: 0,
            chain: Vec::new(),
            observed_hk_domain: false,
            observed_cn_domain: false,
            error: Some("无法为节点创建本地入口客户端".to_owned()),
        };
        probe_result.google = Some(failure.clone());
        probe_result.github = Some(failure);
        return probe_result;
    };

    let (mut google, github) = tokio::join!(
        probe(&client, Service::Google, timeout),
        probe(&client, Service::GitHub, timeout),
    );
    let exit_ip = if with_exit_ip
        && (is_transport_reachable(google.status) || is_transport_reachable(github.status))
    {
        Some(read_exit_ip(&client, Duration::from_secs(4)).await)
    } else {
        None
    };
    if google.status == ProbeStatus::HkRedirect
        && domain_is(&host_of(&google.final_url), "google.com.hk")
        && looks_hong_kong(node, exit_ip.as_ref().and_then(|ip| ip.country.as_deref()))
    {
        google.status = ProbeStatus::GoogleOk;
        google.reason = ProbeStatus::GoogleOk.reason().to_owned();
    }
    probe_result.exit_ip = exit_ip;

    probe_result.candidate = google.status == ProbeStatus::GoogleOk && github.status == ProbeStatus::GithubOk;
    probe_result.rank_key_ms = google.header_ms;

    if let Some(limit) = speed_limit {
        if probe_result.candidate || (is_transport_reachable(google.status) && is_transport_reachable(github.status)) {
            probe_result.speed = Some(read_speed(&client, limit, Duration::from_secs(12)).await);
        }
    }

    probe_result.google = Some(google);
    probe_result.github = Some(github);
    probe_result
}

fn is_transport_reachable(status: ProbeStatus) -> bool {
    matches!(
        status,
        ProbeStatus::GoogleOk
            | ProbeStatus::GithubOk
            | ProbeStatus::CaptchaOrRateLimit
            | ProbeStatus::Blocked
            | ProbeStatus::Consent
            | ProbeStatus::Login
            | ProbeStatus::HkRedirect
            | ProbeStatus::RegionalDomain
    )
}

/// Probe many nodes with a bounded number of concurrent scans, optional per-slot pacing,
/// and a dynamic skip predicate (used for relay circuit breaking).
#[allow(clippy::too_many_arguments)]
pub async fn check_nodes_controlled<F, S>(
    targets: Vec<(String, u16)>,
    concurrency: usize,
    pacing: Duration,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
    should_skip: S,
    on_done: F,
) -> Vec<NodeProbe>
where
    F: Fn(&NodeProbe) + Send + Sync + 'static,
    S: Fn(&str) -> bool + Send + Sync + 'static,
{
    let permits = std::sync::Arc::new(Semaphore::new(concurrency.clamp(1, 32)));
    let should_skip = std::sync::Arc::new(should_skip);
    let on_done = std::sync::Arc::new(on_done);
    let mut tasks = JoinSet::new();
    let mut results = Vec::with_capacity(targets.len());

    for (node, port) in targets {
        let permits = permits.clone();
        let should_skip = should_skip.clone();
        let on_done = on_done.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.expect("semaphore is never closed");
            if should_skip(&node) {
                return None;
            }
            let probe_result = probe_node(&node, port, timeout, with_exit_ip, speed_limit).await;
            on_done(&probe_result);
            if !pacing.is_zero() {
                tokio::time::sleep(pacing).await;
            }
            Some(probe_result)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        if let Ok(Some(probe_result)) = joined {
            results.push(probe_result);
        }
    }
    results
}

/// Probe many nodes with a bounded number of concurrent scans, reporting each completion.
pub async fn check_nodes<F>(
    targets: Vec<(String, u16)>,
    concurrency: usize,
    timeout: Duration,
    with_exit_ip: bool,
    speed_limit: Option<u64>,
    on_done: F,
) -> Vec<NodeProbe>
where
    F: Fn(&NodeProbe) + Send + Sync + 'static,
{
    check_nodes_controlled(
        targets,
        concurrency,
        Duration::ZERO,
        timeout,
        with_exit_ip,
        speed_limit,
        |_| false,
        on_done,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_hosts_are_recognised() {
        assert!(is_google_host("www.google.com"));
        assert!(is_google_host("google.com.hk"));
        assert!(is_google_host("consent.google.com"));
        assert!(!is_google_host("notgoogle.com"));
        assert!(!is_google_host("google.com.evil.example"));
    }

    #[test]
    fn measured_exit_takes_priority_for_hong_kong() {
        assert!(looks_hong_kong("香港 01", None));
        assert!(looks_hong_kong("HK-01", None));
        assert!(looks_hong_kong("US-01", Some("HK")));
        assert!(!looks_hong_kong("HK-01", Some("US")));
        assert!(!looks_hong_kong("Tokyo", None));
    }

    #[test]
    fn captcha_pages_are_rejected() {
        let headers = reqwest::header::HeaderMap::new();
        let status = classify(
            Service::Google,
            "https://www.google.com/sorry/index",
            429,
            b"",
            &headers,
            &[],
            false,
        );
        assert_eq!(status, ProbeStatus::CaptchaOrRateLimit);
    }
}
