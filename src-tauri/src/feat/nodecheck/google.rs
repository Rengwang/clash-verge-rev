use serde_yaml_ng::{Mapping, Value};

use super::{GROUP_CLAUDE, key};

const GOOGLE_DOMAINS: &[&str] = &[
    "GEOSITE,google",
    "GEOSITE,youtube",
    "DOMAIN-SUFFIX,google.com",
    "DOMAIN-SUFFIX,google",
    "DOMAIN-SUFFIX,goog",
    "DOMAIN-SUFFIX,googleapis.com",
    "DOMAIN-SUFFIX,googleapis.cn",
    "DOMAIN-SUFFIX,gstatic.com",
    "DOMAIN-SUFFIX,googleusercontent.com",
    "DOMAIN-SUFFIX,gvt1.com",
    "DOMAIN-SUFFIX,gvt2.com",
    "DOMAIN-SUFFIX,googlevideo.com",
    "DOMAIN-SUFFIX,ytimg.com",
    "DOMAIN-SUFFIX,ai.studio",
    "DOMAIN-SUFFIX,gemma.ai",
    "DOMAIN-SUFFIX,deepmind.com",
    // These Antigravity updaters have dedicated hostnames on shared Cloud Run.
    "DOMAIN,antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "DOMAIN,antigravity-hub-auto-updater-974169037036.us-central1.run.app",
];

const GOOGLE_ADDRESS_RANGES: &[(&str, &str)] = &[
    // Google Public DNS.
    ("IP-CIDR", "8.8.8.8/32"),
    ("IP-CIDR", "8.8.4.4/32"),
    ("IP-CIDR6", "2001:4860:4860::8888/128"),
    ("IP-CIDR6", "2001:4860:4860::8844/128"),
    // Dedicated Meet audio/video ranges, including Workspace and consumer accounts.
    ("IP-CIDR", "74.125.250.0/24"),
    ("IP-CIDR", "74.125.247.128/32"),
    ("IP-CIDR", "142.250.82.0/24"),
    ("IP-CIDR6", "2001:4860:4864:5::/64"),
    ("IP-CIDR6", "2001:4860:4864:4:8000::/128"),
    ("IP-CIDR6", "2001:4860:4864:6::/64"),
];

fn dedicated_claude_rule(rule: &str) -> bool {
    let Some((matcher, target)) = rule.rsplit_once(',') else {
        return false;
    };
    target.eq_ignore_ascii_case(GROUP_CLAUDE)
        || (target == "REJECT"
            && matcher.starts_with("AND,")
            && matcher.contains("(DOMAIN-KEYWORD,claude)")
            && matcher.contains("(DOMAIN-KEYWORD,anthropic)"))
}

pub(super) fn apply_rules(config: &mut Mapping, group: &str) {
    let mut rules = match config.remove("rules") {
        Some(Value::Sequence(rules)) => rules,
        _ => Vec::new(),
    };

    let google_rules: Vec<Value> = GOOGLE_DOMAINS
        .iter()
        .map(|matcher| key(&format!("{matcher},{group}")))
        .chain(
            GOOGLE_ADDRESS_RANGES
                .iter()
                .map(|(family, cidr)| key(&format!("{family},{cidr},{group},no-resolve"))),
        )
        .collect();

    rules.retain(|rule| !google_rules.contains(rule));
    // Keep the user's dedicated Claude rejects ahead of the Google domain and media rules.
    let offset = rules
        .iter()
        .take_while(|rule| rule.as_str().is_some_and(dedicated_claude_rule))
        .count();
    rules.splice(offset..offset, google_rules);
    config.insert(key("rules"), Value::Sequence(rules));
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn google_rules_precede_subscription_routes_and_keep_claude_policy() -> Result<()> {
        let mut config: Mapping = serde_yaml_ng::from_str(
            r#"
rules:
  - "AND,((NETWORK,udp),(OR,((DOMAIN-KEYWORD,claude),(DOMAIN-KEYWORD,anthropic)))),REJECT"
  - "DOMAIN-SUFFIX,claude.ai,Claude Code"
  - "RULE-SET,ChinaMax,DIRECT"
  - "DOMAIN-SUFFIX,google.com,DIRECT"
  - "GEOSITE,github,🌟 纯净节点"
  - "MATCH,🌟 纯净节点"
"#,
        )?;
        let before = config["rules"].as_sequence().cloned().unwrap_or_default();
        apply_rules(&mut config, "Google（体检）");
        let after = config["rules"]
            .as_sequence()
            .ok_or_else(|| anyhow::anyhow!("missing rules"))?;
        assert_eq!(&after[..2], &before[..2]);
        assert_eq!(after[2], key("GEOSITE,google,Google（体检）"));
        assert!(after.contains(&key("DOMAIN-SUFFIX,googleapis.com,Google（体检）")));
        assert!(after.contains(&key("IP-CIDR,8.8.8.8/32,Google（体检）,no-resolve")));
        assert_eq!(&after[after.len() - 4..], &before[2..]);
        let first = config.clone();
        apply_rules(&mut config, "Google（体检）");
        assert_eq!(config, first);
        Ok(())
    }
}
