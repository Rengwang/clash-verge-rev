use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clash_verge_nodecheck::SpeedResult;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use super::key;
use crate::utils::dirs;

pub const RELAY_SUFFIX: &str = " [中转]";
pub const MAX_POOL_RELAYS: usize = 5;

const MANIFEST_FILENAME: &str = "nodecheck-relays.json";
const GROUP_EAST_ASIA: &str = "🔁 中转-亚太";
const GROUP_EUROPE: &str = "🔁 中转-欧洲";
const GROUP_NORTH_AMERICA: &str = "🔁 中转-北美";
const GROUP_GLOBAL: &str = "🔁 中转-全球";
const RELAY_GROUPS: [&str; 4] = [GROUP_EAST_ASIA, GROUP_EUROPE, GROUP_NORTH_AMERICA, GROUP_GLOBAL];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayZone {
    EastAsia,
    Europe,
    NorthAmerica,
    Global,
}

impl RelayZone {
    pub const fn group_name(self) -> &'static str {
        match self {
            Self::EastAsia => GROUP_EAST_ASIA,
            Self::Europe => GROUP_EUROPE,
            Self::NorthAmerica => GROUP_NORTH_AMERICA,
            Self::Global => GROUP_GLOBAL,
        }
    }

    pub fn tier_group_name(self, tier: usize) -> String {
        match tier {
            0 => self.group_name().to_owned(),
            1 => format!("{}-备", self.group_name()),
            n => format!("{}-备{n}", self.group_name()),
        }
    }
}

pub fn is_relay_group(name: &str) -> bool {
    RELAY_GROUPS.contains(&name)
        || RELAY_GROUPS.iter().any(|base| {
            name.strip_prefix(base).is_some_and(|rest| {
                rest == "-备"
                    || rest
                        .strip_prefix("-备")
                        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            })
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RelayPool {
    pub group: String,
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RelaySpec {
    pub original_node: String,
    pub group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayClone {
    pub name: String,
    pub source: String,
    pub group: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRelayManifest {
    pub pools: Vec<RelayPool>,
    pub clones: Vec<RelayClone>,
    #[serde(default = "default_true")]
    pub strip_subscription_groups: bool,
}

impl Default for ProfileRelayManifest {
    fn default() -> Self {
        Self {
            pools: Vec::new(),
            clones: Vec::new(),
            strip_subscription_groups: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayCandidate {
    pub name: String,
    pub server: String,
    pub country: Option<String>,
    pub latency_ms: u64,
    pub speed: Option<SpeedResult>,
    pub plain_ss: bool,
    pub clean_exit: bool,
}

pub fn is_plain_ss_proxy(proxy: &Mapping) -> bool {
    let is_ss = proxy
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("ss"));
    let has_plugin = proxy
        .get("plugin")
        .and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty());
    let has_tls = proxy.get("tls").and_then(Value::as_bool) == Some(true);
    is_ss && !has_plugin && !has_tls
}

pub fn protocol_penalty_ms(plain_ss: bool) -> u64 {
    if plain_ss { 120 } else { 0 }
}

pub fn country_to_zone(country: &str) -> RelayZone {
    match country.to_ascii_uppercase().as_str() {
        "HK" | "TW" | "JP" | "SG" | "KR" | "MO" | "IN" | "MY" | "TH" | "VN" | "PH" | "ID" | "AU" | "NZ" => {
            RelayZone::EastAsia
        }
        "NL" | "DE" | "GB" | "UK" | "FR" | "IT" | "ES" | "TR" | "RU" | "CH" | "SE" | "PL" | "IE" | "AT" | "BE"
        | "FI" | "NO" | "DK" | "CZ" | "UA" | "PT" | "RO" | "HU" | "GR" | "LU" => RelayZone::Europe,
        "US" | "CA" | "MX" => RelayZone::NorthAmerica,
        _ => RelayZone::Global,
    }
}

pub fn infer_country_from_name(name: &str) -> Option<&'static str> {
    const KEYWORD_RULES: [(&str, &[&str]); 17] = [
        ("HK", &["香港", "🇭🇰", "hong kong", "hongkong", "hong-kong", "hong_kong"]),
        ("TW", &["台湾", "臺灣", "🇹🇼", "taiwan"]),
        ("JP", &["日本", "🇯🇵", "japan", "东京", "大阪", "tokyo", "osaka"]),
        ("SG", &["新加坡", "狮城", "🇸🇬", "singapore"]),
        ("KR", &["韩国", "韓國", "首尔", "🇰🇷", "korea", "seoul"]),
        (
            "US",
            &[
                "美国",
                "美國",
                "🇺🇸",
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
        ("CA", &["加拿大", "🇨🇦", "canada", "toronto", "vancouver"]),
        ("NL", &["荷兰", "🇳🇱", "netherlands", "amsterdam"]),
        ("DE", &["德国", "🇩🇪", "germany", "法兰克福", "frankfurt"]),
        (
            "GB",
            &["英国", "🇬🇧", "britain", "england", "united kingdom", "伦敦", "london"],
        ),
        ("FR", &["法国", "🇫🇷", "france", "paris", "巴黎"]),
        ("IT", &["意大利", "🇮🇹", "italy", "milan", "rome"]),
        ("ES", &["西班牙", "🇪🇸", "spain", "madrid"]),
        ("TR", &["土耳其", "🇹🇷", "turkey", "istanbul"]),
        ("RU", &["俄罗斯", "俄国", "🇷🇺", "russia", "moscow", "莫斯科"]),
        ("IN", &["印度", "🇮🇳", "india", "mumbai"]),
        ("AU", &["澳大利亚", "澳洲", "🇦🇺", "australia", "sydney", "melbourne"]),
    ];

    let lowered = name.to_ascii_lowercase();
    for (code, keywords) in KEYWORD_RULES {
        if keywords.iter().any(|keyword| {
            if keyword.is_ascii() {
                lowered.contains(keyword)
            } else {
                name.contains(keyword)
            }
        }) {
            return Some(code);
        }
    }

    let tokens: Vec<&str> = lowered
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    const TOKEN_RULES: [(&str, &[&str]); 17] = [
        ("HK", &["hk", "hkg"]),
        ("TW", &["tw", "twn", "tpe"]),
        ("JP", &["jp", "jpn", "tyo", "kix", "nrt"]),
        ("SG", &["sg", "sgp", "sin"]),
        ("KR", &["kr", "kor", "icn", "sel"]),
        ("US", &["us", "usa", "lax", "sjc", "sea", "nyc", "dfw"]),
        ("CA", &["ca", "can", "yyz", "yvr"]),
        ("NL", &["nl", "nld", "ams"]),
        ("DE", &["de", "deu", "fra"]),
        ("GB", &["gb", "uk", "gbr", "lhr", "lon"]),
        ("FR", &["fr", "fra2", "cdg"]),
        ("IT", &["it", "ita", "mil"]),
        ("ES", &["es", "esp", "mad"]),
        ("TR", &["tr", "tur", "ist"]),
        ("RU", &["ru", "rus", "mow"]),
        ("IN", &["in", "ind", "bom"]),
        ("AU", &["au", "aus", "syd"]),
    ];
    for (code, codes) in TOKEN_RULES {
        if codes.iter().any(|code| tokens.contains(code)) {
            return Some(code);
        }
    }
    None
}

pub fn target_zone_for_node(name: &str, country: Option<&str>) -> RelayZone {
    country
        .or_else(|| infer_country_from_name(name))
        .map_or(RelayZone::Global, country_to_zone)
}

pub fn zone_affinity_penalty_ms(relay_country: Option<&str>, target_zone: RelayZone) -> u64 {
    let normalized = relay_country.map(str::to_ascii_uppercase);
    let code = normalized.as_deref();
    match target_zone {
        RelayZone::EastAsia => match code {
            Some("HK" | "JP" | "TW" | "SG" | "KR") => 0,
            Some(c) if country_to_zone(c) == RelayZone::EastAsia => 40,
            Some("US" | "CA") => 350,
            None => 120,
            Some(_) => 400,
        },
        RelayZone::Europe => match code {
            Some(c) if country_to_zone(c) == RelayZone::Europe => 0,
            Some("SG" | "HK" | "JP" | "TW") => 90,
            Some("US" | "CA") => 350,
            None => 160,
            Some(_) => 200,
        },
        RelayZone::NorthAmerica => match code {
            Some("US" | "CA") => 0,
            Some("JP" | "HK" | "TW" | "SG" | "KR") => 60,
            None => 120,
            Some(_) => 260,
        },
        RelayZone::Global => match code {
            Some("HK" | "SG" | "JP" | "TW") => 0,
            Some("US" | "CA") => 80,
            None => 100,
            Some(_) => 150,
        },
    }
}

pub fn speed_penalty_ms(speed: Option<&SpeedResult>) -> u64 {
    let Some(speed) = speed else {
        return 0;
    };
    if speed.error.is_some() || speed.mbps < 0.5 {
        400
    } else if speed.mbps < 2.0 {
        200
    } else if speed.mbps < 5.0 {
        80
    } else if speed.mbps < 10.0 {
        30
    } else if speed.mbps < 30.0 {
        15
    } else {
        0
    }
}

pub fn select_relays_for_zone(candidates: &[RelayCandidate], target_zone: RelayZone, max_count: usize) -> Vec<String> {
    if max_count == 0 || candidates.is_empty() {
        return Vec::new();
    }

    let mut ranked: Vec<(u64, &RelayCandidate)> = candidates
        .iter()
        .map(|candidate| {
            let score = zone_affinity_penalty_ms(candidate.country.as_deref(), target_zone)
                .saturating_add(candidate.latency_ms)
                .saturating_add(speed_penalty_ms(candidate.speed.as_ref()))
                .saturating_add(protocol_penalty_ms(candidate.plain_ss))
                .saturating_add(if candidate.clean_exit { 0 } else { 15 });
            (score, candidate)
        })
        .collect();
    ranked.sort_by(|(score_a, a), (score_b, b)| score_a.cmp(score_b).then_with(|| a.name.cmp(&b.name)));

    let mut selected = Vec::with_capacity(max_count.min(ranked.len()));
    let mut selected_names = HashSet::new();
    let mut seen_servers = HashSet::new();

    // Pass 1: prefer distinct server hosts so a single dead IP doesn't wipe out the pool.
    for (_, candidate) in &ranked {
        if selected.len() >= max_count {
            break;
        }
        let server_key = candidate.server.trim().to_ascii_lowercase();
        if !server_key.is_empty() && seen_servers.insert(server_key) && selected_names.insert(candidate.name.clone()) {
            selected.push(candidate.name.clone());
        }
    }

    // Pass 2: fill remaining slots from top-ranked candidates.
    for (_, candidate) in &ranked {
        if selected.len() >= max_count {
            break;
        }
        if selected_names.insert(candidate.name.clone()) {
            selected.push(candidate.name.clone());
        }
    }

    selected
}

fn manifest_path() -> Result<PathBuf> {
    Ok(dirs::app_home_dir()?.join(MANIFEST_FILENAME))
}

fn read_all_manifests(path: &PathBuf) -> HashMap<String, ProfileRelayManifest> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn load_profile_manifest(profile_uid: &str) -> ProfileRelayManifest {
    if profile_uid.is_empty() {
        return ProfileRelayManifest::default();
    }
    let Ok(path) = manifest_path() else {
        return ProfileRelayManifest::default();
    };
    read_all_manifests(&path).remove(profile_uid).unwrap_or_default()
}

pub fn save_profile_manifest(
    profile_uid: &str,
    manifest: Option<ProfileRelayManifest>,
) -> Result<Option<ProfileRelayManifest>> {
    let path = manifest_path()?;
    let mut all = read_all_manifests(&path);
    let previous = all.get(profile_uid).cloned();

    match manifest {
        Some(m) if !m.clones.is_empty() || !m.strip_subscription_groups => {
            all.insert(profile_uid.to_owned(), m);
        }
        _ => {
            all.remove(profile_uid);
        }
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("创建中转配置目录失败")?;
    }
    let json = serde_json::to_string_pretty(&all).context("序列化中转配置失败")?;
    std::fs::write(&path, json).context("写入中转配置失败")?;
    Ok(previous)
}

pub fn apply_relay_overlay(config: &mut Mapping, manifest: &ProfileRelayManifest) -> Vec<Value> {
    if manifest.clones.is_empty() || manifest.pools.is_empty() {
        return Vec::new();
    }

    let clone_names: HashSet<&str> = manifest.clones.iter().map(|c| c.name.as_str()).collect();
    let Some(proxies_seq) = config.get("proxies").and_then(Value::as_sequence) else {
        return Vec::new();
    };

    let mut available_sources: HashMap<String, Mapping> = HashMap::new();
    for item in proxies_seq {
        if let Some(map) = item.as_mapping()
            && let Some(name) = map.get("name").and_then(Value::as_str)
            && !clone_names.contains(name)
        {
            available_sources.insert(name.to_owned(), map.clone());
        }
    }

    let mut active_groups = HashSet::new();
    let mut relay_groups = Vec::new();
    for pool in &manifest.pools {
        let mut seen = HashSet::new();
        let valid_relays: Vec<Value> = pool
            .relays
            .iter()
            .filter(|name| available_sources.contains_key(name.as_str()) && seen.insert(name.as_str()))
            .map(|name| key(name))
            .collect();
        if valid_relays.is_empty() {
            continue;
        }
        active_groups.insert(pool.group.as_str());
        let group_map = Mapping::from_iter([
            (key("name"), key(&pool.group)),
            (key("type"), key("fallback")),
            (key("proxies"), Value::Sequence(valid_relays)),
            (key("url"), key("http://www.gstatic.com/generate_204")),
            (key("interval"), Value::from(180u64)),
            (key("lazy"), Value::Bool(true)),
            (key("hidden"), Value::Bool(true)),
        ]);
        relay_groups.push(Value::Mapping(group_map));
    }

    if active_groups.is_empty() {
        return Vec::new();
    }

    let mut clones_to_insert = Vec::new();
    let mut inserted_clone_names = HashSet::new();
    for clone in &manifest.clones {
        if !active_groups.contains(clone.group.as_str()) {
            continue;
        }
        let Some(source_map) = available_sources.get(&clone.source) else {
            continue;
        };
        if !inserted_clone_names.insert(clone.name.clone()) {
            continue;
        }
        let mut cloned_proxy = source_map.clone();
        cloned_proxy.insert(key("name"), key(&clone.name));
        cloned_proxy.insert(key("dialer-proxy"), key(&clone.group));
        clones_to_insert.push(Value::Mapping(cloned_proxy));
    }

    if clones_to_insert.is_empty() {
        return Vec::new();
    }

    if let Some(Value::Sequence(proxies)) = config.get_mut("proxies") {
        proxies.retain(|item| {
            item.get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| !inserted_clone_names.contains(name))
        });
        proxies.extend(clones_to_insert);
    }

    relay_groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(name: &str, server: &str, country: Option<&str>, latency_ms: u64, mbps: Option<f64>) -> RelayCandidate {
        RelayCandidate {
            name: name.to_owned(),
            server: server.to_owned(),
            country: country.map(str::to_owned),
            latency_ms,
            speed: mbps.map(|m| SpeedResult {
                mbps: m,
                bytes: 1024 * 1024,
                elapsed_ms: 1000,
                first_byte_ms: Some(100),
                error: None,
            }),
            plain_ss: false,
            clean_exit: true,
        }
    }

    #[test]
    fn relay_scoring_allows_fast_dirty_hub_and_penalizes_plain_ss() {
        let mut dirty_fast = cand("HK Dirty Fast", "hk1.example.com", Some("HK"), 50, Some(50.0));
        dirty_fast.clean_exit = false;
        let clean_slower = cand("HK Clean Slower", "hk2.example.com", Some("HK"), 90, Some(15.0));
        let mut plain_ss = cand("HK Plain SS", "hk3.example.com", Some("HK"), 40, Some(50.0));
        plain_ss.plain_ss = true;

        // dirty_fast:   0 + 50 + 0  + 0   + 15 = 65
        // clean_slower: 0 + 90 + 15 + 0   + 0  = 105
        // plain_ss:     0 + 40 + 0  + 120 + 0  = 160
        let picked = select_relays_for_zone(&[plain_ss, clean_slower, dirty_fast], RelayZone::EastAsia, 5);
        assert_eq!(picked, vec!["HK Dirty Fast", "HK Clean Slower", "HK Plain SS"]);

        let ss_map: Mapping = serde_yaml_ng::from_str("name: a\ntype: ss\n").unwrap();
        let vless_map: Mapping = serde_yaml_ng::from_str("name: b\ntype: vless\n").unwrap();
        let ss_plugin_map: Mapping = serde_yaml_ng::from_str("name: c\ntype: ss\nplugin: obfs\n").unwrap();
        assert!(is_plain_ss_proxy(&ss_map));
        assert!(!is_plain_ss_proxy(&vless_map));
        assert!(!is_plain_ss_proxy(&ss_plugin_map));
    }

    #[test]
    fn east_asia_target_prefers_hk_jp_sg_over_fast_us() {
        let candidates = vec![
            cand("US Fast", "us.example.com", Some("US"), 40, Some(20.0)),
            cand("JP A", "jp.example.com", Some("JP"), 70, Some(15.0)),
            cand("HK B", "hk.example.com", Some("HK"), 60, Some(12.0)),
        ];
        let picked = select_relays_for_zone(&candidates, RelayZone::EastAsia, 5);
        assert_eq!(picked, vec!["HK B", "JP A", "US Fast"]);
    }

    #[test]
    fn europe_target_prefers_fast_eu_or_asia_hub_over_us_and_penalizes_slow_relay() {
        let candidates = vec![
            cand("US Fast", "us.example.com", Some("US"), 50, Some(20.0)),
            cand("EU Slow", "de.example.com", Some("DE"), 120, Some(0.3)),
            cand("SG Hub", "sg.example.com", Some("SG"), 80, Some(15.0)),
            cand("EU Good", "nl.example.com", Some("NL"), 140, Some(12.0)),
        ];
        // EU Good: 0 + 140 + 0 = 140
        // SG Hub: 90 + 80 + 0 = 170
        // US Fast: 260 + 50 + 0 = 310
        // EU Slow: 0 + 120 + 400 = 520
        let picked = select_relays_for_zone(&candidates, RelayZone::Europe, 5);
        assert_eq!(picked, vec!["EU Good", "SG Hub", "US Fast", "EU Slow"]);
    }

    #[test]
    fn server_diversity_picks_distinct_servers_before_duplicates() {
        let candidates = vec![
            cand("JP 1", "same-ip.example.com", Some("JP"), 50, Some(15.0)),
            cand("JP 2", "same-ip.example.com", Some("JP"), 55, Some(15.0)),
            cand("JP 3", "same-ip.example.com", Some("JP"), 60, Some(15.0)),
            cand("HK 1", "hk-ip.example.com", Some("HK"), 70, Some(15.0)),
            cand("SG 1", "sg-ip.example.com", Some("SG"), 80, Some(15.0)),
        ];
        let picked = select_relays_for_zone(&candidates, RelayZone::EastAsia, 3);
        assert_eq!(picked, vec!["JP 1", "HK 1", "SG 1"]);
    }

    #[test]
    fn apply_relay_overlay_clones_fresh_proxies_dedups_and_handles_missing_sources() {
        let mut config: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - {name: 日本 A, type: ss, server: jp.example.com, port: 443}
  - {name: 台湾, type: ss, server: tw.example.com, port: 443}
  - {name: '台湾 [中转]', type: ss, server: old.example.com, port: 443, dialer-proxy: old}
",
        )
        .unwrap();

        let manifest = ProfileRelayManifest {
            strip_subscription_groups: true,
            pools: vec![
                RelayPool {
                    group: GROUP_EAST_ASIA.into(),
                    relays: vec!["已删除节点".into(), "日本 A".into(), "日本 A".into()],
                },
                RelayPool {
                    group: GROUP_EUROPE.into(),
                    relays: vec!["不存在的节点".into()],
                },
            ],
            clones: vec![
                RelayClone {
                    name: "台湾 [中转]".into(),
                    source: "台湾".into(),
                    group: GROUP_EAST_ASIA.into(),
                },
                RelayClone {
                    name: "荷兰 [中转]".into(),
                    source: "荷兰".into(),
                    group: GROUP_EUROPE.into(),
                },
            ],
        };

        let groups = apply_relay_overlay(&mut config, &manifest);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], key(GROUP_EAST_ASIA));
        assert_eq!(groups[0]["type"], key("fallback"));
        assert_eq!(groups[0]["proxies"], Value::Sequence(vec![key("日本 A")]));

        let proxies = config["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3);
        let cloned = proxies.iter().find(|p| p["name"] == key("台湾 [中转]")).unwrap();
        assert_eq!(cloned["server"], key("tw.example.com"));
        assert_eq!(cloned["dialer-proxy"], key(GROUP_EAST_ASIA));
    }

    #[test]
    fn relay_group_names_include_backup_suffix() {
        assert_eq!(RelayZone::EastAsia.tier_group_name(0), "🔁 中转-亚太");
        assert_eq!(RelayZone::EastAsia.tier_group_name(1), "🔁 中转-亚太-备");
        assert_eq!(RelayZone::EastAsia.tier_group_name(2), "🔁 中转-亚太-备2");
        assert!(is_relay_group("🔁 中转-亚太"));
        assert!(is_relay_group("🔁 中转-亚太-备"));
        assert!(is_relay_group("🔁 中转-亚太-备2"));
        assert!(is_relay_group("🔁 中转-欧洲-备"));
        assert!(!is_relay_group("🔁 中转-亚太-备x"));
        assert!(!is_relay_group("普通组"));
    }
}
