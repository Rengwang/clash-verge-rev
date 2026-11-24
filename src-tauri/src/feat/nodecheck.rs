mod google;
mod scan;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use crate::config::{Config, profiles::PROFILE_WRITE_LOCK};

pub use scan::{ScanSnapshot, clear_scan, scan_snapshot, start_scan};

const GROUP_PURE: &str = "🌟 纯净节点";
const GROUP_CLAUDE: &str = "Claude Code";
const GROUP_GOOGLE: &str = "Google";
const GROUP_ALL: &str = "⚡ 全部节点";
const REGION_GROUPS: [&str; 7] = ["美国", "台湾", "新加坡", "日本", "香港", "多国", "俄罗斯"];
const CLEAN_REGIONS: [&str; 5] = ["美国", "台湾", "新加坡", "日本", "多国"];
const REGIONAL_SELECTORS: [&str; 3] = [GROUP_PURE, GROUP_CLAUDE, GROUP_GOOGLE];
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
    REGIONAL_SELECTORS.contains(&name) || name == GROUP_ALL || REGION_GROUPS.contains(&name)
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

fn region_group(name: &str, nodes: &[&str], available: &HashMap<String, Option<String>>) -> Mapping {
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
    for entry in entries {
        if available.contains_key(&entry.node)
            && seen.insert(entry.node.as_str())
            && let Some(region) = region_of(&entry.node, entry.country.as_deref())
        {
            buckets.entry(region).or_default().push(&entry.node);
        }
    }

    let mut planned = Vec::new();
    let mut summaries = Vec::new();
    planned.push(Value::Mapping(selector(GROUP_PURE, CLEAN_REGIONS.map(key))));
    for name in REGION_GROUPS {
        let nodes = buckets.remove(name).unwrap_or_default();
        summaries.push(GroupSummary {
            name: name.into(),
            members: nodes.len(),
        });
        planned.push(Value::Mapping(region_group(name, &nodes, available)));
    }
    for name in [GROUP_CLAUDE, GROUP_GOOGLE] {
        planned.push(Value::Mapping(selector(name, CLEAN_REGIONS.map(key))));
    }
    summaries.push(GroupSummary {
        name: GROUP_GOOGLE.into(),
        members: CLEAN_REGIONS.len(),
    });
    planned.push(Value::Mapping(all_nodes_group()));
    (planned, summaries)
}

pub(crate) fn overlay_nodecheck_groups(config: &mut Mapping, saved: &[Value]) -> Vec<String> {
    let completed = REGION_GROUPS
        .iter()
        .any(|name| saved.iter().any(|group| group_name(group) == Some(name)));
    let legacy: Vec<_> = if completed {
        Vec::new()
    } else {
        saved
            .iter()
            .find(|group| group_name(group) == Some(GROUP_PURE))
            .and_then(|group| group.get("proxies"))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|node| VettedNode {
                node: node.into(),
                country: None,
            })
            .collect()
    };
    let direct = scan::direct_names(config).map(|name| (name.to_owned(), None)).collect();
    let (mut groups, _) = plan_groups(&legacy, &direct);
    for group in &mut groups[1..=REGION_GROUPS.len()] {
        if let Some(saved_group) = saved
            .iter()
            .find(|saved_group| group_name(saved_group) == group_name(group))
        {
            *group = saved_group.clone();
        }
    }

    // Names in the extension identify regions. Only the effective group name changes on a collision.
    let aliases = runtime_group_names(config);
    for (region, group) in REGION_GROUPS.iter().zip(&mut groups[1..=REGION_GROUPS.len()]) {
        if let Some(group) = group.as_mapping_mut() {
            group.insert(key("name"), key(&aliases[region]));
        }
    }
    let parents = CLEAN_REGIONS.map(|region| key(&aliases[region]));
    let google_name = &aliases[GROUP_GOOGLE];
    for group in &mut groups {
        if let Some(name) = group_name(group).filter(|name| REGIONAL_SELECTORS.contains(name)) {
            let name = if name == GROUP_GOOGLE { google_name } else { name };
            *group = Value::Mapping(selector(name, parents.clone()));
        }
    }

    let original = config.remove("proxy-groups");
    if let Some(Value::Sequence(original)) = original {
        groups.extend(
            original
                .into_iter()
                .filter(|group| !group_name(group).is_some_and(is_saved_group)),
        );
    }
    config.insert(key("proxy-groups"), Value::Sequence(groups));
    google::apply_rules(config, google_name);
    REGION_GROUPS.map(|region| aliases[region].clone()).into()
}

pub(crate) fn allow_empty_nodecheck_groups(config: &mut Mapping, regions: &[String]) {
    let Some(Value::Sequence(groups)) = config.get_mut("proxy-groups") else {
        return;
    };
    for group in groups
        .iter_mut()
        .filter(|group| group_name(group).is_some_and(|name| regions.iter().any(|region| region == name)))
    {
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

pub async fn apply_groups(profile_uid: String, entries: Vec<VettedNode>) -> Result<Vec<GroupSummary>> {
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
    let available = scan::available_nodes(&config).await?;
    let (groups, summaries) = plan_groups(&entries, &available);
    let existing = crate::cmd::read_profile_file(groups_uid.clone())
        .await
        .map_err(|error| anyhow!("读取分组扩展失败：{error}"))?;
    let root = update_extension(&existing, groups)?;
    let outcome = crate::cmd::save_profile::save_profile_file_locked(groups_uid, serde_yaml_ng::to_string(&root)?)
        .await
        .map_err(|error| anyhow!("保存分组扩展失败：{error}"))?;
    if !outcome.is_valid() {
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
        });
        let available = scan::direct_names(&original)
            .map(|name| (name.to_owned(), None))
            .collect();
        let (groups, _) = plan_groups(&entries, &available);
        let extension = update_extension("prepend: []", groups)?;
        let saved = extension["prepend"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing prepend"))?;
        let mut runtime = original.clone();
        let regions = overlay_nodecheck_groups(&mut runtime, saved);
        allow_empty_nodecheck_groups(&mut runtime, &regions);

        assert_eq!(runtime.get("proxies"), original.get("proxies"));
        let rendered = runtime["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?;
        assert_eq!(group_name(&saved[2]), Some("台湾"));
        assert_eq!(group_name(&rendered[2]), Some("台湾（体检） 3"));
        assert_eq!(
            rendered[2]["proxies"],
            Value::Sequence(["台湾 B", "台湾"].map(key).into())
        );
        assert_eq!(rendered[0]["proxies"][1], key("台湾（体检） 3"));
        assert_eq!(rendered[8]["proxies"], rendered[0]["proxies"]);
        assert_eq!(rendered[9]["proxies"], rendered[8]["proxies"]);
        assert_eq!(group_name(&rendered[9]), Some("Google（体检）"));
        assert_eq!(runtime["rules"][0], key("GEOSITE,google,Google（体检）"));
        assert_eq!(group_name(&rendered[5]), Some("香港（体检）"));
        assert_eq!(rendered[5]["filter"], key("(?!)"));
        assert_eq!(group_name(&rendered[11]), Some("台湾（体检） 2"));
        assert_eq!(rendered[11]["proxies"][0], key("台湾"));
        Ok(())
    }

    #[test]
    fn refresh_keeps_manual_members_and_reapplies_them_after_scripts() -> Result<()> {
        let entries = [
            VettedNode {
                node: "US second".into(),
                country: Some("US".into()),
            },
            VettedNode {
                node: "US first".into(),
                country: Some("US".into()),
            },
            VettedNode {
                node: "US exit HK".into(),
                country: Some("HK".into()),
            },
            VettedNode {
                node: "🇷🇺 Moscow".into(),
                country: None,
            },
            VettedNode {
                node: "🇨🇦 Toronto".into(),
                country: None,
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
            "proxies: [{name: US new, type: ss}]\nproxy-groups: [{name: 美国, type: url-test, proxies: [US new]}, {name: custom}]\n",
        )?;
        overlay_nodecheck_groups(&mut refreshed, saved);
        let groups = refreshed["proxy-groups"]
            .as_sequence()
            .ok_or_else(|| anyhow!("missing groups"))?;
        let members = |index: usize| groups[index].get("proxies").cloned();
        assert_eq!(
            groups.iter().filter_map(group_name).collect::<Vec<_>>(),
            [
                GROUP_PURE,
                "美国",
                "台湾",
                "新加坡",
                "日本",
                "香港",
                "多国",
                "俄罗斯",
                GROUP_CLAUDE,
                GROUP_GOOGLE,
                GROUP_ALL,
                "custom"
            ],
        );
        assert_eq!(members(0), members(8));
        assert_eq!(members(8), members(9));
        assert_eq!(group_name(&saved[9]), Some(GROUP_GOOGLE));
        assert_eq!(members(0), Some(Value::Sequence(CLEAN_REGIONS.map(key).into())));
        assert_eq!(
            members(1),
            Some(Value::Sequence(["US second", "US first"].map(key).into()))
        );
        assert_eq!(members(5), Some(Value::Sequence(vec![key("US exit HK")])));
        assert_eq!(members(6), Some(Value::Sequence(vec![key("🇨🇦 Toronto")])));
        assert_eq!(members(7), Some(Value::Sequence(vec![key("🇷🇺 Moscow")])));
        assert_eq!(groups[10].get("include-all"), Some(&Value::Bool(true)));
        assert_eq!(extension["delete"], Value::Sequence(vec![key("old")]));
        assert_eq!(group_name(&extension["append"][0]), Some("also-custom"));
        Ok(())
    }
}
