//! One-time import of the two local SOCKS endpoints used by the Mac split
//! profile. Read rule metadata only. PPX credentials are never used.
use super::{AppRule, DomainRule, Plan};
use ipnet::{Ipv4Subnets, Ipv6Subnets};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::IpAddr,
    path::Path,
};

const INVALID: &str =
    "无法转换本机 Proxifier 配置。可用「选择配置目录」导入 v2rayN，再手动添加分流规则";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Profile {
    proxy_list: ProxyList,
    rule_list: RuleList,
}
#[derive(Deserialize)]
struct ProxyList {
    #[serde(rename = "Proxy")]
    items: Vec<Proxy>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Proxy {
    #[serde(rename = "@id")]
    id: String,
    #[serde(rename = "@type")]
    kind: String,
    address: String,
    port: u16,
}
#[derive(Deserialize)]
struct RuleList {
    #[serde(rename = "Rule")]
    items: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Rule {
    #[serde(rename = "@enabled")]
    enabled: bool,
    applications: Option<String>,
    targets: Option<String>,
    ports: Option<String>,
    action: Action,
}
#[derive(Deserialize)]
struct Action {
    #[serde(rename = "@type")]
    kind: String,
    #[serde(rename = "$text", default)]
    reference: String,
}

fn items(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(';')
        .map(|v| v.trim().trim_matches('"'))
        .filter(|v| !v.is_empty())
}

fn app_path(name: &str) -> Option<&str> {
    match name {
        "com.deepseek.dsh*" => Some("DeepSeek Harness.app"),
        "com.openai.codex*" => Some("Codex.app"),
        "com.openai.chat*" => Some("ChatGPT.app"),
        "com.google.antigravity*"
        | "com.anthropic.claude*"
        | "com.initex.proxifier*"
        | "2dust.v2rayN" => None,
        _ => Some(name),
    }
}

fn targets(raw: &str) -> Result<(&'static str, Vec<String>), String> {
    if let Some((first, last)) = raw.split_once('-') {
        match (first.parse::<IpAddr>(), last.parse::<IpAddr>()) {
            (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) if a <= b => {
                return Ok((
                    "ip",
                    Ipv4Subnets::new(a, b, 0).map(|r| r.to_string()).collect(),
                ))
            }
            (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) if a <= b => {
                return Ok((
                    "ip",
                    Ipv6Subnets::new(a, b, 0).map(|r| r.to_string()).collect(),
                ))
            }
            (Ok(_), Ok(_)) => return Err(INVALID.into()),
            _ => (),
        }
    }
    if raw.parse::<IpAddr>().is_ok() {
        return Ok(("ip", vec![super::import::ip_range(raw)?]));
    }
    if let Some(suffix) = raw.strip_prefix("*.") {
        return Ok(("suffix", vec![suffix.to_ascii_lowercase()]));
    }
    Ok(("full", vec![raw.to_ascii_lowercase()]))
}

pub fn read(origin: &Path, plan: &mut Plan) -> Result<(), String> {
    let path = origin
        .parent()
        .ok_or(INVALID)?
        .join("LocalProxyRouting/Office-Residential-Split.ppx");
    crate::bindings::check_local_file(&path).map_err(|_| INVALID)?;
    if fs::metadata(&path).map_err(|_| INVALID)?.len() > 1024 * 1024 {
        return Err(INVALID.into());
    }
    let xml = zeroize::Zeroizing::new(fs::read_to_string(path).map_err(|_| INVALID)?);
    let profile: Profile = quick_xml::de::from_str(&xml).map_err(|_| INVALID)?;
    let mut proxies = HashMap::new();
    for proxy in profile.proxy_list.items {
        if proxy.address != "127.0.0.1" || proxy.kind != "SOCKS5" {
            return Err(INVALID.into());
        }
        let target = match proxy.port {
            10808 => "normal",
            10818 => "isp",
            _ => return Err(INVALID.into()),
        };
        if proxies.insert(proxy.id, target).is_some() {
            return Err(INVALID.into());
        }
    }
    let mut paths = HashSet::new();
    let mut domains = HashSet::new();
    for rule in profile.rule_list.items.into_iter().filter(|r| r.enabled) {
        let action = match rule.action.kind.as_str() {
            "Direct" => "direct",
            "Block" => "block",
            "Proxy" => *proxies.get(&rule.action.reference).ok_or(INVALID)?,
            _ => return Err(INVALID.into()),
        };
        if rule.ports.is_some() || (rule.targets.is_some() && rule.applications.is_some()) {
            return Err(INVALID.into());
        }
        if let Some(apps) = rule.applications {
            for path in items(&apps).filter_map(app_path) {
                if paths.insert(path.to_ascii_lowercase()) {
                    plan.apps.push(AppRule {
                        enabled: true,
                        path: path.into(),
                        target: action.into(),
                    });
                }
            }
        } else if let Some(values) = rule.targets {
            for value in items(&values) {
                if value.starts_with('%') && value.ends_with('%') && action == "direct" {
                    continue;
                }
                let (kind, patterns) = targets(value)?;
                for suffix in patterns {
                    if domains.insert((kind, suffix.clone())) {
                        plan.domains.push(DomainRule {
                            kind: kind.into(),
                            suffix,
                            target: action.into(),
                            enabled: true,
                        });
                    }
                }
            }
        } else if action != "direct" {
            return Err(INVALID.into());
        }
    }
    Ok(())
}
