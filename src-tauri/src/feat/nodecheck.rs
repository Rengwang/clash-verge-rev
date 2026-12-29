mod google;
mod relay;
mod scan;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use crate::config::{Config, profiles::PROFILE_WRITE_LOCK};

pub use relay::{ProfileRelayManifest, RelayClone, RelayPool, RelaySpec};
pub use scan::{ScanSnapshot, clear_scan, scan_snapshot, start_scan};

const GROUP_PURE: &str = "🌟 纯净节点";
const GROUP_CLAUDE: &str = "Claude Code";
const GROUP_GOOGLE: &str = "Google";
const GROUP_ALL: &str = "⚡ 全部节点";
const REGION_GROUPS: [&str; 7] = ["美国", "台湾", "新加坡", "日本", "香港", "多国", "俄罗斯"];
const CLEAN_REGIONS: [&str; 5] = ["美国", "台湾", "新加坡", "日本", "多国"];
const GOOGLE_REGIONS: [&str; 6] = ["美国", "台湾", "新加坡", "日本", "香港", "多国"];
const REGIONAL_SELECTORS: [&str; 2] = [GROUP_CLAUDE, GROUP_GOOGLE];
const MULTI_COUNTRIES: [&str; 8] = ["GB", "CA", "ES", "IN", "TR", "IT", "NL", "DE"];
const METADATA_FILTER: &str = r"(?i)^[^A-Za-z0-9\p{Han}]*(?:剩余流量|已用流量|总流量|距离下次重置剩余|下次重置|套餐到期|到期时间|订阅到期|重置时间|官网|官方频道|官方群|跳转域名|traffic remaining|expires?|expiry)(?:\s*[:：]|$)|请勿连接|请勿选择";
const EXCLUDED_TYPES: &str = "Direct|Reject|RejectDrop|Compatible|Pass|PassRule|Dns";

static METADATA: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(METADATA_FILTER).expect("valid subscription metadata filter"));

#[derive(Debug, Clone, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct VettedNode {
    pub node: String,
    pub country: Option<String>,
    #[serde(default)]
    pub relay: Option<RelaySpec>,
}

#[derive(Debug, Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct GroupSummary {
    pub name: String,
    pub members: usize,
}

fn key(name: &str) -> Value {
    Value::from(name)
}

fn group_name(group: &Value) -> Option<&str> {
    group.get("name").and_then(Value::as_str)
}

fn is_saved_group(name: &str) -> bool {
    matches!(name, GROUP_PURE | GROUP_ALL) || REGIONAL_SELECTORS.contains(&name) || REGION_GROUPS.contains(&name)
}

const REGION_ALIAS_SUFFIX: &str = "（体检）";

pub(super) fn is_nodecheck_group(name: &str) -> bool {
    is_saved_group(name)
        || aliasable_groups().any(|region| {
            name.strip_prefix(region)
                .and_then(|suffix| suffix.strip_prefix(REGION_ALIAS_SUFFIX))
                .is_some_and(|index| {
                    index.is_empty() || index.strip_prefix(' ').is_some_and(|n| n.parse::<usize>().is_ok())
                })
        })
}

fn aliasable_groups() -> impl Iterator<Item = &'static str> {
    REGION_GROUPS.into_iter().chain([GROUP_GOOGLE])
}

fn runtime_group_names(config: &Mapping) -> HashMap<&'static str, String> {
    let proxies = config
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(group_name);
    let providers = config
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .into_iter()
        .flat_map(Mapping::keys)
        .filter_map(Value::as_str);
    let collisions: HashSet<_> = proxies.chain(providers).collect();
    let group_names = config
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(group_name);
    let mut occupied: HashSet<_> = collisions.iter().copied().map(str::to_owned).collect();
    occupied.extend(group_names.map(str::to_owned));

    aliasable_groups()
        .map(|region| {
            if !collisions.contains(region) {
                return (region, region.to_owned());
            }
            let base = format!("{region}{REGION_ALIAS_SUFFIX}");
            let mut candidate = base.clone();
            let mut index = 2;
            while !occupied.insert(candidate.clone()) {
                candidate = format!("{base} {index}");
                index += 1;
            }
            (region, candidate)
        })
        .collect()
}

fn region_of(node: &str, country: Option<&str>) -> Option<&'static str> {
    match country {
        Some("US") => Some("美国"),
        Some("TW") => Some("台湾"),
        Some("SG") => Some("新加坡"),
        Some("JP") => Some("日本"),
        Some("HK") => Some("香港"),
        Some("RU") => Some("俄罗斯"),
        Some(code) if MULTI_COUNTRIES.contains(&code) => Some("多国"),
        Some(_) => None,
        None if clash_verge_nodecheck::looks_hong_kong(node, None) => Some("香港"),
        None => region_by_name(node),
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
                "🇺🇸",
                "america",
                "洛杉矶",
                "圣何塞",
                "西雅图",
                "达拉斯",
                "纽约",
                "硅谷",
            ],
        ),
        ("台湾", &["台湾", "臺灣", "🇹🇼", "taiwan"]),
        ("新加坡", &["新加坡", "狮城", "🇸🇬", "singapore"]),
        ("日本", &["日本", "japan", "🇯🇵", "东京", "大阪", "tokyo", "osaka"]),
        ("香港", &["香港", "hong kong", "🇭🇰", "hongkong"]),
        ("俄罗斯", &["俄罗斯", "俄国", "russia", "🇷🇺", "moscow", "莫斯科"]),
        (
            "多国",
            &[
                "英国",
                "🇬🇧",
                "🇨🇦",
                "🇪🇸",
                "🇮🇳",
                "🇹🇷",
                "🇮🇹",
                "🇳🇱",
                "🇩🇪",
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
    const CODE_RULES: [(&str, &[&str]); 7] = [
        ("美国", &["us", "usa", "la"]),
        ("台湾", &["tw", "twn", "tpe"]),
        ("新加坡", &["sg", "sgp", "sin"]),
        ("日本", &["jp", "jpn", "tyo"]),
        ("香港", &["hk", "hkg"]),
        ("俄罗斯", &["ru", "rus", "mow"]),
        ("多国", &["uk", "gb", "ca", "es", "in", "tr", "it", "nl", "de"]),
    ];
    for (region, codes) in CODE_RULES {
        if codes.iter().any(|code| tokens.contains(code)) {
            return Some(region);
        }
    }
    None
}

fn selector(name: &str, members: impl IntoIterator<Item = Value>) -> Mapping {
    Mapping::from_iter([
        (key("name"), key(name)),
        (key("type"), key("select")),
        (key("proxies"), Value::Sequence(members.into_iter().collect())),
        (key("empty-fallback"), key("REJECT")),
    ])
}

fn all_nodes_group() -> Mapping {
    let mut group = selector(GROUP_ALL, []);
    group.insert(key("include-all"), Value::Bool(true));
    group.insert(key("exclude-filter"), key(METADATA_FILTER));
    group.insert(key("exclude-type"), key(EXCLUDED_TYPES));
    group
}

fn exact_name(name: &str) -> String {
    format!(r"\A{}\z", regex::escape(name).replace('`', r"\x60"))
}

fn ranked_group(name: &str, nodes: &[&str], available: &HashMap<String, Option<String>>) -> Mapping {
    let mut providers = Vec::new();
    let mut direct = Vec::new();
    for node in nodes {
        match available.get(*node) {
            Some(Some(provider)) if !providers.contains(&key(provider)) => providers.push(key(provider)),
            Some(None) => direct.push(key(node)),
            _ => {}
        }
    }

    let mut group = selector(name, direct);
    if !providers.is_empty() {
        group.insert(key("use"), Value::Sequence(providers));
        let filters = nodes.iter().map(|node| exact_name(node)).collect::<Vec<_>>();
        group.insert(key("filter"), key(&filters.join("`")));
    }
    group
}

fn plan_groups(entries: &[VettedNode], available: &HashMap<String, Option<String>>) -> (Vec<Value>, Vec<GroupSummary>) {
    let mut buckets: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut ranked_nodes = Vec::new();
    for entry in entries {
        if !available.contains_key(&entry.node) || !seen.insert(entry.node.as_str()) {
            continue;
        }
        ranked_nodes.push(entry.node.as_str());
        if let Some(region) = region_of(&entry.node, entry.country.as_deref()) {
            buckets.entry(region).or_default().push(&entry.node);
        }
    }

    let mut pure = ranked_group(GROUP_PURE, &ranked_nodes, available);
    // An explicit provider list distinguishes a saved node ranking from old region-only layouts.
    pure.entry(key("use")).or_insert_with(|| Value::Sequence(Vec::new()));
    let mut planned = vec![
        Value::Mapping(pure),
        Value::Mapping(selector(GROUP_GOOGLE, GOOGLE_REGIONS.map(key))),
    ];
    let mut summaries = vec![
        GroupSummary {
            name: GROUP_PURE.into(),
            members: ranked_nodes.len(),
        },
        GroupSummary {
            name: GROUP_GOOGLE.into(),
            members: GOOGLE_REGIONS.len(),
        },
    ];
    for name in REGION_GROUPS {
        let nodes = buckets.remove(name).unwrap_or_default();
        summaries.push(GroupSummary {
            name: name.into(),
            members: nodes.len(),
        });
        planned.push(Value::Mapping(ranked_group(name, &nodes, available)));
    }
    planned.push(Value::Mapping(selector(GROUP_CLAUDE, CLEAN_REGIONS.map(key))));
    planned.push(Value::Mapping(all_nodes_group()));
    (planned, summaries)
}

pub(crate) fn overlay_nodecheck_groups(config: &mut Mapping, profile_uid: &str, saved: &[Value]) -> Vec<String> {
    let manifest = if profile_uid.is_empty() {
        ProfileRelayManifest::default()
    } else {
        relay::load_profile_manifest(profile_uid)
    };
    overlay_nodecheck_groups_with_manifest(config, saved, &manifest)
}

pub(crate) fn overlay_nodecheck_groups_with_manifest(
    config: &mut Mapping,
    saved: &[Value],
    manifest: &ProfileRelayManifest,
) -> Vec<String> {
    let relay_groups = relay::apply_relay_overlay(config, manifest);
    let saved_pure = saved
        .iter()
        .find(|group| group_name(group) == Some(GROUP_PURE))
        .and_then(Value::as_mapping)
        .filter(|group| {
            group.contains_key("use")
                || group
                    .get("proxies")
                    .and_then(Value::as_sequence)
                    .is_some_and(|members| !members.iter().map(Value::as_str).eq(CLEAN_REGIONS.map(Some)))
        });
    let completed = saved
        .iter()
        .any(|group| group_name(group).is_some_and(|name| REGION_GROUPS.contains(&name)));
    let legacy: Vec<_> = if completed {
        Vec::new()
    } else {
        saved_pure
            .and_then(|group| group.get("proxies"))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|node| VettedNode {
                node: node.into(),
                country: None,
                relay: None,
            })
            .collect()
    };
    let direct: HashMap<_, _> = scan::direct_names(config).map(|name| (name.to_owned(), None)).collect();
    let (mut groups, _) = plan_groups(&legacy, &direct);

    // Names in the extension identify regions. Only the effective group name changes on a collision.
    let aliases = runtime_group_names(config);
    let parents = CLEAN_REGIONS.map(|region| key(&aliases[region]));
    let google_parents = GOOGLE_REGIONS.map(|region| key(&aliases[region]));
    let google_name = &aliases[GROUP_GOOGLE];
    for group in &mut groups {
        match group_name(group) {
            Some(GROUP_PURE) => {
                let pure = saved_pure.map_or_else(
                    || selector(GROUP_PURE, parents.clone()),
                    |saved| {
                        let mut saved = saved.clone();
                        if let Some(Value::Sequence(members)) = saved.get_mut("proxies") {
                            members.retain(|node| node.as_str().is_some_and(|name| direct.contains_key(name)));
                        }
                        saved
                    },
                );
                *group = Value::Mapping(pure);
            }
            Some(GROUP_GOOGLE) => {
                *group = Value::Mapping(selector(google_name, google_parents.clone()));
            }
            Some(GROUP_CLAUDE) => {
                *group = Value::Mapping(selector(GROUP_CLAUDE, parents.clone()));
            }
            Some(name) if REGION_GROUPS.contains(&name) => {
                let effective_name = &aliases[name];
                if let Some(saved_group) = saved.iter().find(|saved_group| group_name(saved_group) == Some(name)) {
                    *group = saved_group.clone();
                }
                if let Some(group) = group.as_mapping_mut() {
                    group.insert(key("name"), key(effective_name));
                }
            }
            _ => {}
        }
    }

    let has_nodecheck_saved = saved
        .iter()
        .any(|group| group_name(group).is_some_and(is_saved_group));
    let should_strip = has_nodecheck_saved && manifest.strip_subscription_groups;
    let mut kept_custom_names: HashSet<&str> = saved
        .iter()
        .filter_map(group_name)
        .filter(|name| !is_saved_group(name) && !relay::is_relay_group(name))
        .collect();
    kept_custom_names.insert("Linux.do");

    let original = config.remove("proxy-groups");
    let removed_group_fallbacks = if should_strip {
        original
            .as_ref()
            .and_then(Value::as_sequence)
            .map(|items| resolve_removed_group_fallbacks(items))
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    if let Some(Value::Sequence(original)) = original {
        groups.extend(original.into_iter().filter(|group| {
            let Some(name) = group_name(group) else {
                return false;
            };
            if is_saved_group(name) || relay::is_relay_group(name) {
                return false;
            }
            if should_strip {
                kept_custom_names.contains(name)
            } else {
                true
            }
        }));
    }
    groups.extend(relay_groups);
    config.insert(key("proxy-groups"), Value::Sequence(groups));
    google::apply_rules(config, google_name);
    if should_strip {
        let mut valid_targets: HashSet<String> = config
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(group_name)
            .map(str::to_owned)
            .collect();
        valid_targets.extend(scan::direct_names(config).map(str::to_owned));
        rewrite_dangling_rule_targets(config, &valid_targets, &removed_group_fallbacks, GROUP_PURE);
    }
    REGION_GROUPS.map(|region| aliases[region].clone()).into()
}

fn canonical_builtin_policy(target: &str) -> Option<&'static str> {
    match target.to_ascii_uppercase().as_str() {
        "DIRECT" => Some("DIRECT"),
        "REJECT" => Some("REJECT"),
        "REJECT-DROP" => Some("REJECT-DROP"),
        "PASS" => Some("PASS"),
        "PASS-RULE" => Some("PASS-RULE"),
        "COMPATIBLE" => Some("COMPATIBLE"),
        _ => None,
    }
}

fn is_builtin_policy(target: &str) -> bool {
    canonical_builtin_policy(target).is_some()
}

fn resolve_removed_group_fallbacks(original: &[Value]) -> HashMap<String, String> {
    let first_member: HashMap<&str, &str> = original
        .iter()
        .filter_map(|group| {
            let name = group_name(group)?;
            let first = group.get("proxies")?.as_sequence()?.first()?.as_str()?;
            Some((name, first))
        })
        .collect();

    let mut fallbacks = HashMap::new();
    for &name in first_member.keys() {
        let mut current = name;
        let mut seen = HashSet::new();
        for _ in 0..8 {
            if !seen.insert(current) {
                break;
            }
            let Some(&next) = first_member.get(current) else {
                break;
            };
            if let Some(policy) = canonical_builtin_policy(next) {
                fallbacks.insert(name.to_owned(), policy.to_owned());
                break;
            }
            current = next;
        }
    }
    fallbacks
}

fn rewrite_dangling_rule_targets(
    config: &mut Mapping,
    valid_targets: &HashSet<String>,
    removed_fallbacks: &HashMap<String, String>,
    fallback: &str,
) {
    let Some(Value::Sequence(rules)) = config.get_mut("rules") else {
        return;
    };
    for rule in rules.iter_mut() {
        let Some(text) = rule.as_str() else {
            continue;
        };
        if text
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SUB-RULE,"))
        {
            continue;
        }
        let mut prefix = text;
        let mut options: Vec<&str> = Vec::new();
        while let Some((head, tail)) = prefix.rsplit_once(',') {
            let trimmed = tail.trim();
            if trimmed.eq_ignore_ascii_case("no-resolve") || trimmed.eq_ignore_ascii_case("src") {
                options.push(trimmed);
                prefix = head;
            } else {
                break;
            }
        }
        let Some((matcher, raw_target)) = prefix.rsplit_once(',') else {
            continue;
        };
        let target = raw_target.trim();
        if is_builtin_policy(target) || valid_targets.contains(target) {
            continue;
        }
        let replacement = removed_fallbacks.get(target).map(String::as_str).unwrap_or(fallback);
        options.reverse();
        let rewritten = if options.is_empty() {
            format!("{matcher},{replacement}")
        } else {
            format!("{matcher},{replacement},{}", options.join(","))
        };
        *rule = key(&rewritten);
    }
}

pub(crate) fn allow_empty_nodecheck_groups(config: &mut Mapping, regions: &[String]) {
    let Some(Value::Sequence(groups)) = config.get_mut("proxy-groups") else {
        return;
    };
    for group in groups.iter_mut().filter(|group| {
        group_name(group).is_some_and(|name| name == GROUP_PURE || regions.iter().any(|region| region == name))
    }) {
        if let Some(group) = group.as_mapping_mut()
            && group
                .get("proxies")
                .and_then(Value::as_sequence)
                .is_none_or(Vec::is_empty)
            && group.get("use").and_then(Value::as_sequence).is_none_or(Vec::is_empty)
        {
            // Mihomo requires a source even when a selector has no eligible members.
            group.insert(key("include-all-proxies"), Value::Bool(true));
            group.insert(key("filter"), key("(?!)"));
        }
    }
}

pub async fn apply_groups(
    profile_uid: String,
    entries: Vec<VettedNode>,
    relay_pools: Vec<RelayPool>,
    strip_subscription_groups: bool,
) -> Result<Vec<GroupSummary>> {
    let _profile_write = PROFILE_WRITE_LOCK.lock().await;
    if scan_snapshot().running {
        bail!("请等待本次检测结束");
    }
    let profiles = Config::profiles().await;
    let profiles = profiles.latest_arc();
    if profiles.current.as_deref() != Some(profile_uid.as_str()) {
        bail!("当前订阅与检测报告不匹配，请切回原订阅或重新检测");
    }
    let item = profiles.get_item(profile_uid.as_str())?;
    let groups_uid = item
        .current_groups()
        .ok_or_else(|| anyhow!("当前订阅未绑定「分组」扩展"))?
        .to_string();
    let config = scan::runtime_mapping().await?;
    let mut available = scan::available_nodes(&config).await?;
    let direct_set: HashSet<String> = scan::direct_names(&config).map(str::to_owned).collect();

    let mut used_groups = HashSet::new();
    let mut clones = Vec::new();
    for entry in &entries {
        if let Some(spec) = &entry.relay
            && direct_set.contains(&spec.original_node)
        {
            used_groups.insert(spec.group.clone());
            clones.push(RelayClone {
                name: entry.node.clone(),
                source: spec.original_node.clone(),
                group: spec.group.clone(),
            });
        }
    }
    let pools: Vec<RelayPool> = relay_pools
        .into_iter()
        .filter(|pool| !pool.relays.is_empty() && used_groups.contains(&pool.group))
        .collect();
    let active_groups: HashSet<String> = pools.iter().map(|pool| pool.group.clone()).collect();
    clones.retain(|clone| active_groups.contains(&clone.group));
    for clone in &clones {
        available.insert(clone.name.clone(), None);
    }
    let manifest = ProfileRelayManifest {
        pools,
        clones,
        strip_subscription_groups,
    };

    let (groups, summaries) = plan_groups(&entries, &available);
    let existing = crate::cmd::read_profile_file(groups_uid.clone())
        .await
        .map_err(|error| anyhow!("读取分组扩展失败：{error}"))?;
    let root = update_extension(&existing, groups)?;
    let prev_manifest = relay::save_profile_manifest(&profile_uid, Some(manifest))?;
    let save_result =
        crate::cmd::save_profile::save_profile_file_locked(groups_uid, serde_yaml_ng::to_string(&root)?).await;
    let outcome = match save_result {
        Ok(outcome) => outcome,
        Err(error) => {
            let _ = relay::save_profile_manifest(&profile_uid, prev_manifest);
            return Err(anyhow!("保存分组扩展失败：{error}"));
        }
    };
    if !outcome.is_valid() {
        let _ = relay::save_profile_manifest(&profile_uid, prev_manifest);
        bail!("分组扩展未通过校验：{outcome}");
    }
    Ok(summaries)
}

fn update_extension(existing: &str, mut groups: Vec<Value>) -> Result<Mapping> {
    let mut root = match serde_yaml_ng::from_str(existing)? {
        Value::Null => Mapping::new(),
        Value::Mapping(mapping) => mapping,
        _ => bail!("分组扩展顶层必须是映射"),
    };
    for field in ["prepend", "append"] {
        let mut old = match root.remove(field) {
            Some(Value::Sequence(items)) => items,
            Some(Value::Null) | None => Vec::new(),
            Some(_) => bail!("分组扩展中的 {field} 必须是列表"),
        };
        old.retain(|group| !group_name(group).is_some_and(is_saved_group));
        if field == "prepend" {
            groups.append(&mut old);
            root.insert(key(field), Value::Sequence(std::mem::take(&mut groups)));
        } else {
            root.insert(key(field), Value::Sequence(old));
        }
    }
    root.entry(key("delete")).or_insert_with(|| Value::Sequence(Vec::new()));
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_name_nodes_keep_their_names_and_selectors_use_the_region_alias() -> Result<()> {
        let original: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - {name: 台湾, type: ss}
  - {name: 台湾（体检）, type: ss}
  - {name: 台湾 B, type: ss}
  - {name: 香港, type: ss}
  - {name: Google, type: ss}
proxy-groups:
  - {name: 台湾（体检） 2, type: select, proxies: [台湾]}
",
        )?;
        let entries = ["台湾 B", "台湾"].map(|node| VettedNode {
            node: node.into(),
            country: Some("TW".into()),
            relay: None,
        });
        let available = scan::direct_names(&original)
            .map(|name| (name.to_owned(), None))
            .collect();
        let (groups, _) = plan_groups(&entries, &available);
        let extension = update_extension(
            "prepend: [{name: 台湾（体检） 2, type: select, proxies: [台湾]}]",
            groups,
        )?;
        let saved = extension["prepend"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing prepend"))?;
        let mut runtime = original.clone();
        let regions = overlay_nodecheck_groups_with_manifest(&mut runtime, saved, &ProfileRelayManifest::default());
        allow_empty_nodecheck_groups(&mut runtime, &regions);

        assert_eq!(runtime.get("proxies"), original.get("proxies"));
        let rendered = runtime["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?;
        assert_eq!(group_name(&saved[3]), Some("台湾"));
        assert_eq!(group_name(&rendered[3]), Some("台湾（体检） 3"));
        assert_eq!(
            rendered[3]["proxies"],
            Value::Sequence(["台湾 B", "台湾"].map(key).into())
        );
        assert_eq!(rendered[0]["proxies"], rendered[3]["proxies"]);
        assert_eq!(rendered[1]["proxies"][1], key("台湾（体检） 3"));
        assert_eq!(rendered[1]["proxies"][4], key("香港（体检）"));
        assert_eq!(
            rendered[9]["proxies"],
            Value::Sequence(["美国", "台湾（体检） 3", "新加坡", "日本", "多国"].map(key).into())
        );
        assert_eq!(group_name(&rendered[1]), Some("Google（体检）"));
        assert_eq!(runtime["rules"][0], key("GEOSITE,google,Google（体检）"));
        assert_eq!(group_name(&rendered[6]), Some("香港（体检）"));
        assert_eq!(rendered[6]["filter"], key("(?!)"));
        assert_eq!(group_name(&rendered[11]), Some("台湾（体检） 2"));
        assert_eq!(rendered[11]["proxies"][0], key("台湾"));
        Ok(())
    }

    #[test]
    fn overlay_strips_subscription_groups_and_rewrites_dangling_rules() -> Result<()> {
        let mut config: Mapping = serde_yaml_ng::from_str(
            r#"
proxies:
  - {name: US A, type: ss}
  - {name: TW A, type: ss}
proxy-groups:
  - {name: NCloud, type: select, proxies: [US A]}
  - {name: Netflix, type: select, proxies: [NCloud]}
  - {name: TikTok, type: select, proxies: [NCloud]}
  - {name: Microsoft, type: select, proxies: [NCloud]}
  - {name: Telegram, type: select, proxies: [NCloud]}
  - {name: BiliBili, type: select, proxies: [DIRECT, NCloud]}
  - {name: AdBlock, type: select, proxies: [REJECT, DIRECT]}
  - {name: Domestic, type: select, proxies: [BiliBili]}
  - {name: Linux.do, type: select, proxies: [TW A]}
  - {name: custom, type: select, proxies: [US A]}
rules:
  - "DOMAIN-SUFFIX,claude.ai,Claude Code"
  - "DOMAIN-SUFFIX,tiktok.com,TikTok"
  - "RULE-SET,BiliBili,BiliBili"
  - "RULE-SET,AdBlock,AdBlock"
  - "RULE-SET,Domestic,Domestic"
  - "IP-CIDR,1.2.3.4/32,Netflix,no-resolve"
  - "DOMAIN-SUFFIX,linux.do,Linux.do"
  - "RULE-SET,ChinaMax,DIRECT"
  - "DOMAIN,blocked.example,REJECT"
  - "MATCH,NCloud"
"#,
        )?;
        let entries = [
            VettedNode {
                node: "US A".into(),
                country: Some("US".into()),
                relay: None,
            },
            VettedNode {
                node: "TW A".into(),
                country: Some("TW".into()),
                relay: None,
            },
        ];
        let available = scan::direct_names(&config)
            .map(|name| (name.to_owned(), None))
            .collect();
        let (planned, _) = plan_groups(&entries, &available);
        let extension = update_extension("prepend: [{name: custom}]", planned)?;
        let saved = extension["prepend"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing prepend"))?;

        let mut kept_config = config.clone();
        overlay_nodecheck_groups_with_manifest(&mut config, saved, &ProfileRelayManifest::default());
        let names: Vec<&str> = config["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?
            .iter()
            .filter_map(group_name)
            .collect();
        for removed in ["NCloud", "Netflix", "TikTok", "Microsoft", "Telegram", "BiliBili", "AdBlock", "Domestic"] {
            assert!(!names.contains(&removed), "{removed} should be stripped");
        }
        assert!(names.contains(&"Linux.do"));
        assert!(names.contains(&"custom"));
        assert_eq!(names.len(), 13);

        let rules: Vec<&str> = config["rules"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing rules"))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(rules.contains(&"DOMAIN-SUFFIX,claude.ai,Claude Code"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,tiktok.com,🌟 纯净节点"));
        assert!(rules.contains(&"RULE-SET,BiliBili,DIRECT"));
        assert!(rules.contains(&"RULE-SET,AdBlock,REJECT"));
        assert!(rules.contains(&"RULE-SET,Domestic,DIRECT"));
        assert!(rules.contains(&"IP-CIDR,1.2.3.4/32,🌟 纯净节点,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,linux.do,Linux.do"));
        assert!(rules.contains(&"RULE-SET,ChinaMax,DIRECT"));
        assert!(rules.contains(&"DOMAIN,blocked.example,REJECT"));
        assert!(rules.contains(&"MATCH,🌟 纯净节点"));

        overlay_nodecheck_groups_with_manifest(
            &mut kept_config,
            saved,
            &ProfileRelayManifest {
                strip_subscription_groups: false,
                ..ProfileRelayManifest::default()
            },
        );
        let kept_names: Vec<&str> = kept_config["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?
            .iter()
            .filter_map(group_name)
            .collect();
        for preserved in ["NCloud", "Netflix", "TikTok", "Microsoft", "Telegram", "Linux.do", "custom"] {
            assert!(kept_names.contains(&preserved), "{preserved} should be kept when disabled");
        }
        let kept_rules: Vec<&str> = kept_config["rules"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing rules"))?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(kept_rules.contains(&"DOMAIN-SUFFIX,tiktok.com,TikTok"));
        assert!(kept_rules.contains(&"MATCH,NCloud"));
        Ok(())
    }

    #[test]
    fn rewrite_dangling_rule_targets_handles_unicode_matchers_and_sub_rules() {
        let mut config: Mapping = serde_yaml_ng::from_str(
            r#"
rules:
  - "MATCH,🌟 纯净节点"
  - "SUB-RULE,(NETWORK,tcp),RemovedGroup"
  - "DOMAIN-SUFFIX,example.com,NCloud"
  - "IP-CIDR,1.2.3.4/32,NCloud,no-resolve,src"
  - "MATCH,NCloud"
"#,
        )
        .unwrap();
        let valid_targets = HashSet::from([GROUP_PURE.to_owned()]);

        rewrite_dangling_rule_targets(&mut config, &valid_targets, &HashMap::new(), GROUP_PURE);

        let rules: Vec<&str> = config["rules"]
            .as_sequence()
            .unwrap_or_else(|| panic!("missing rules"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules,
            [
                "MATCH,🌟 纯净节点",
                "SUB-RULE,(NETWORK,tcp),RemovedGroup",
                "DOMAIN-SUFFIX,example.com,🌟 纯净节点",
                "IP-CIDR,1.2.3.4/32,🌟 纯净节点,no-resolve,src",
                "MATCH,🌟 纯净节点",
            ]
        );
    }

    #[test]
    fn old_nested_pure_selection_survives_until_a_ranked_result_is_applied() -> Result<()> {
        let saved = [Value::Mapping(selector(GROUP_PURE, CLEAN_REGIONS.map(key)))];
        let mut runtime: Mapping = serde_yaml_ng::from_str("proxies: [{name: 台湾, type: ss}]")?;
        let empty_names =
            overlay_nodecheck_groups_with_manifest(&mut runtime, &saved, &ProfileRelayManifest::default());
        allow_empty_nodecheck_groups(&mut runtime, &empty_names);
        assert_eq!(runtime["proxy-groups"][0]["proxies"][1], key("台湾（体检）"));
        assert_eq!(group_name(&runtime["proxy-groups"][1]), Some(GROUP_GOOGLE));

        let (ranked, _) = plan_groups(&[], &HashMap::new());
        let empty_names =
            overlay_nodecheck_groups_with_manifest(&mut runtime, &ranked, &ProfileRelayManifest::default());
        allow_empty_nodecheck_groups(&mut runtime, &empty_names);
        let pure = &runtime["proxy-groups"][0];
        assert_eq!(pure["proxies"], Value::Sequence(Vec::new()));
        assert_eq!(pure["empty-fallback"], key("REJECT"));
        assert_eq!(pure["filter"], key("(?!)"));
        Ok(())
    }

    #[test]
    fn refresh_keeps_manual_members_and_reapplies_them_after_scripts() -> Result<()> {
        let entries = [
            VettedNode {
                node: "US second".into(),
                country: Some("US".into()),
                relay: None,
            },
            VettedNode {
                node: "US first".into(),
                country: Some("US".into()),
                relay: None,
            },
            VettedNode {
                node: "US exit HK".into(),
                country: Some("HK".into()),
                relay: None,
            },
            VettedNode {
                node: "🇷🇺 Moscow".into(),
                country: None,
                relay: None,
            },
            VettedNode {
                node: "🇨🇦 Toronto".into(),
                country: None,
                relay: None,
            },
            VettedNode {
                node: "Unclassified".into(),
                country: Some("FR".into()),
                relay: None,
            },
        ];
        let nodes = entries.iter().map(|entry| (entry.node.clone(), None)).collect();
        let (planned, _) = plan_groups(&entries, &nodes);
        let extension = update_extension(
            "prepend: [{name: custom}]\nappend: [{name: also-custom}]\ndelete: [old]\n",
            planned,
        )?;
        let saved = extension["prepend"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing prepend"))?;
        let mut refreshed: Mapping = serde_yaml_ng::from_str(
            "proxies: [{name: US new, type: ss}, {name: US first, type: ss}, {name: US exit HK, type: ss}, {name: 🇷🇺 Moscow, type: ss}, {name: 🇨🇦 Toronto, type: ss}, {name: Unclassified, type: ss}]\nproxy-groups: [{name: 美国, type: url-test, proxies: [US new]}, {name: custom}]\n",
        )?;
        overlay_nodecheck_groups_with_manifest(&mut refreshed, saved, &ProfileRelayManifest::default());
        let groups = refreshed["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?;
        let members = |index: usize| groups[index].get("proxies").cloned();
        assert_eq!(
            groups.iter().filter_map(group_name).collect::<Vec<_>>(),
            [
                GROUP_PURE,
                GROUP_GOOGLE,
                "美国",
                "台湾",
                "新加坡",
                "日本",
                "香港",
                "多国",
                "俄罗斯",
                GROUP_CLAUDE,
                GROUP_ALL,
                "custom"
            ],
        );
        assert_eq!(members(1), Some(Value::Sequence(GOOGLE_REGIONS.map(key).into())));
        assert_eq!(members(9), Some(Value::Sequence(CLEAN_REGIONS.map(key).into())));
        assert_eq!(group_name(&saved[1]), Some(GROUP_GOOGLE));
        assert_eq!(
            saved[0]["proxies"],
            Value::Sequence(entries.each_ref().map(|entry| key(&entry.node)).into())
        );
        assert_eq!(
            members(0),
            Some(Value::Sequence(
                ["US first", "US exit HK", "🇷🇺 Moscow", "🇨🇦 Toronto", "Unclassified"]
                    .map(key)
                    .into()
            ))
        );
        assert_eq!(
            members(2),
            Some(Value::Sequence(["US second", "US first"].map(key).into()))
        );
        assert_eq!(members(6), Some(Value::Sequence(vec![key("US exit HK")])));
        assert_eq!(members(7), Some(Value::Sequence(vec![key("🇨🇦 Toronto")])));
        assert_eq!(members(8), Some(Value::Sequence(vec![key("🇷🇺 Moscow")])));
        assert_eq!(groups[10].get("include-all"), Some(&Value::Bool(true)));
        assert_eq!(extension["delete"], Value::Sequence(vec![key("old")]));
        assert_eq!(group_name(&extension["append"][0]), Some("also-custom"));
        Ok(())
    }

    #[test]
    fn relay_clones_flow_through_plan_overlay_and_cleanup() -> Result<()> {
        let manifest = ProfileRelayManifest {
            strip_subscription_groups: true,
            pools: vec![RelayPool {
                group: "🔁 中转-亚太".into(),
                relays: vec!["日本 A".into(), "香港 A".into()],
            }],
            clones: vec![RelayClone {
                name: "台湾 [中转]".into(),
                source: "台湾".into(),
                group: "🔁 中转-亚太".into(),
            }],
        };
        let entries = [
            VettedNode {
                node: "日本 A".into(),
                country: Some("JP".into()),
                relay: None,
            },
            VettedNode {
                node: "台湾 [中转]".into(),
                country: Some("TW".into()),
                relay: Some(RelaySpec {
                    original_node: "台湾".into(),
                    group: "🔁 中转-亚太".into(),
                }),
            },
        ];
        let available = HashMap::from([
            ("日本 A".to_owned(), None),
            ("香港 A".to_owned(), None),
            ("台湾 [中转]".to_owned(), None),
        ]);
        let (planned, _) = plan_groups(&entries, &available);
        let extension = update_extension("prepend: []", planned)?;
        let saved = extension["prepend"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing prepend"))?;

        let mut runtime: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - {name: 日本 A, type: ss, server: jp.example.com, port: 443}
  - {name: 香港 A, type: ss, server: hk.example.com, port: 443}
  - {name: 台湾, type: ss, server: tw.example.com, port: 443}
proxy-groups:
  - {name: 🔁 中转-亚太, type: fallback, proxies: [旧节点]}
",
        )?;
        let regions = overlay_nodecheck_groups_with_manifest(&mut runtime, saved, &manifest);
        let mut runtime = crate::enhance::cleanup_proxy_groups(runtime);
        allow_empty_nodecheck_groups(&mut runtime, &regions);

        let groups = runtime["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?;
        let tw_group = groups.iter().find(|g| group_name(g) == Some("台湾（体检）")).unwrap();
        assert_eq!(tw_group["proxies"], Value::Sequence(vec![key("台湾 [中转]")]));

        let relay_groups: Vec<_> = groups
            .iter()
            .filter(|g| group_name(g) == Some("🔁 中转-亚太"))
            .collect();
        assert_eq!(relay_groups.len(), 1);
        assert_eq!(
            relay_groups[0]["proxies"],
            Value::Sequence(vec![key("日本 A"), key("香港 A")])
        );
        Ok(())
    }
}
