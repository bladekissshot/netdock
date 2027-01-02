//! Interpret a single managed Clash API snapshot. The core decides the rule
//! group and chain. Only narrow a group using predicates in the running plan.
use super::{import, Plan};
use ipnet::IpNet;
use regex::Regex;
use serde_json::{json, Value};
use std::{collections::BTreeMap, net::IpAddr};

pub(super) type Labels = BTreeMap<String, Vec<String>>;
const INVALID: &str = "无法解析托管连接";
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

fn suffix(host: &str, value: &str) -> bool {
    host == value
        || host
            .strip_suffix(value)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

struct Destination<'a> {
    host: &'a str,
    ip: Option<IpAddr>,
    path: &'a str,
}

#[derive(Default)]
struct Patterns(BTreeMap<String, Option<Regex>>);

impl Patterns {
    fn matches(&mut self, expr: &str, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        if !self.0.contains_key(expr) {
            if self.0.len() >= 512 {
                return false;
            }
            self.0.insert(
                expr.into(),
                regex::RegexBuilder::new(expr)
                    .size_limit(256 * 1024)
                    .build()
                    .ok(),
            );
        }
        self.0[expr].as_ref().is_some_and(|r| r.is_match(value))
    }

    fn condition(&mut self, dest: &Destination, kind: &str, value: &str) -> bool {
        match kind {
            "ip" => dest.ip.is_some_and(|ip| {
                value.parse::<IpNet>().is_ok_and(|net| net.contains(&ip))
                    || value.parse::<IpAddr>() == Ok(ip)
            }),
            "full" => dest.host == value,
            "suffix" => suffix(dest.host, value),
            "keyword" => dest.host.contains(value),
            "regex" => self.matches(value, dest.host),
            _ => false,
        }
    }
}

fn hit(title: &str, detail: &str) -> Value {
    json!({"title":title,"detail":detail})
}

fn identify(rule: &str, dest: &Destination, plan: &Plan, patterns: &mut Patterns) -> Value {
    let base = plan.base_rules.as_deref().unwrap_or_default();
    let live = rule.split_once("rule_set=nd-live-").map(|(_, rest)| {
        rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .next()
            .unwrap_or_default()
    });
    let group = |title: &str, source: &str, target: &str, slot: Option<usize>| json!({"title":title,"detail":"命中规则组","source":source,"target":target,"slot":slot});
    let row = |title: &str, source: &str, i: usize, kind: &str, value: &str, target: &str| json!({"title":title,"detail":value,"source":source,"index":i,"kind":kind,"target":target});
    if let Some(tag) = live {
        match tag {
            "direct" => return hit("直连模式", "常规入口"),
            "global" => return hit("全局模式", "常规入口"),
            "allowed" => return hit("白名单外直连", "应用 TUN"),
            _ => {}
        }
        if let Some((kind, index)) = tag.split_once('-') {
            if matches!(kind, "policy" | "private") {
                if let Some((index, r)) = index
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| plan.policies().get(i).map(|r| (i, r)))
                {
                    let detail = if kind == "private" {
                        "私有地址直连"
                    } else {
                        r.domain
                            .iter()
                            .find(|s| *s == dest.host)
                            .or_else(|| r.suffix.iter().find(|s| suffix(dest.host, s)))
                            .map(String::as_str)
                            .unwrap_or(if !dest.path.is_empty() {
                                file_name(dest.path)
                            } else {
                                "组合规则"
                            })
                    };
                    return json!({"source":"policy","index":index,"title":r.name,"detail":detail});
                }
            }
        }
        if tag == "pinned" || tag.starts_with("priority-") {
            let pinned = tag == "pinned";
            let target = tag.strip_prefix("priority-").unwrap_or("isp");
            let title = if pinned {
                "固定 ISP 网站"
            } else {
                "优先规则"
            };
            for (i, r) in plan.domains.iter().enumerate() {
                if r.enabled
                    && r.target == target
                    && (!pinned || matches!(r.kind.as_str(), "full" | "suffix"))
                    && patterns.condition(dest, &r.kind, &r.suffix)
                {
                    return row(title, "extra", i, &r.kind, &r.suffix, target);
                }
            }
            return group(title, "extra", target, None);
        }
        if let Some(target) = tag.strip_prefix("apps-") {
            for (i, r) in plan.apps.iter().enumerate() {
                if r.enabled
                    && r.target == target
                    && import::pattern(&r.path).is_ok_and(|p| patterns.matches(&p, dest.path))
                {
                    return row("应用进程", "app", i, "app", file_name(&r.path), target);
                }
            }
            return group("应用进程", "app", target, None);
        }
        let parts: Vec<_> = tag.split('-').collect();
        if let ["base", slot, target] | ["set", slot, _, target] = parts.as_slice() {
            if let Ok(slot) = slot.parse::<usize>() {
                let set = parts[0] == "set";
                let title = if set { "规则集" } else { "基础规则" };
                for (i, r) in base.iter().enumerate() {
                    if !r.enabled || r.slot != slot || r.target != *target {
                        continue;
                    }
                    let matched = if set {
                        r.kind == "set"
                            && rule
                                .split_whitespace()
                                .any(|s| s.strip_prefix("rule_set=") == Some(&r.value))
                    } else {
                        patterns.condition(dest, &r.kind, &r.value)
                    };
                    if matched {
                        return row(title, "base", i, &r.kind, &r.value, target);
                    }
                }
                return group(title, "base", target, Some(slot));
            }
        }
    }
    if rule == "final" {
        return hit("默认出站", "未命中分流规则");
    }
    if rule.contains("route(oc-") {
        return hit(
            "办公网段",
            if cfg!(windows) {
                "OpenConnect"
            } else {
                "VPN 分流路由"
            },
        );
    }
    let predicate = rule.split(" => ").next().unwrap_or_default();
    let fixed = match predicate {
        "ip_is_private=true" => Some(("private", "私有地址", "私网直连")),
        "inbound=fixed" => Some(("fixed", "专用入口", "固定 ISP 入口")),
        _ => None,
    };
    if let Some((kind, title, detail)) = fixed {
        if let Some((i, r)) = base.iter().enumerate().find(|(_, r)| r.kind == kind) {
            return row(title, "base", i, kind, detail, &r.target);
        }
        return hit(title, detail);
    }
    if rule.contains("ip_is_private") {
        return hit("私有地址", "内置直连策略");
    }
    if rule.contains("process_path_regex") {
        return hit("进程策略", "内置应用分流");
    }
    if rule.contains("ip_cidr=") {
        return hit("目标网段", "内置路由");
    }
    hit("其他规则", "未定位具体条件")
}

pub(super) fn kind(tags: &[Value]) -> &'static str {
    let has = |s: &str| tags.iter().any(|t| t == s);
    let leaf = tags.first().and_then(Value::as_str).unwrap_or_default();
    if leaf.starts_with("oc-") {
        "vpn"
    } else if matches!(leaf, "direct" | "normal-direct" | "nd-local") {
        "direct"
    } else if has("proxy") || leaf.starts_with("line-") {
        "normal"
    } else if has("nd-isp-chain") || leaf.starts_with("path-") {
        "isp"
    } else {
        "unknown"
    }
}

pub(super) fn channel(kind: &str) -> &str {
    match kind {
        "normal" => "proxy",
        "vpn" => "oc",
        _ => kind,
    }
}

pub(super) fn identity(meta: &Value) -> (String, String) {
    let process = file_name(meta["processPath"].as_str().unwrap_or_default());
    let host = meta["host"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target = if !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(char::is_control)
        && !host.contains(['/', '@', '?', '#', '\\'])
    {
        host
    } else {
        meta["destinationIP"]
            .as_str()
            .and_then(|v| v.parse::<IpAddr>().ok())
            .map(|v| v.to_string())
            .unwrap_or_default()
    };
    (
        process
            .chars()
            .filter(|c| !c.is_control())
            .take(255)
            .collect(),
        target,
    )
}

fn route(tags: &[Value], labels: &Labels) -> Value {
    let kind = kind(tags);
    let leaf = tags.first().and_then(Value::as_str).unwrap_or_default();
    let hops = labels.get(leaf).map(Vec::as_slice).unwrap_or_default();
    json!({"kind":kind,"hops":hops,"bypass":kind=="normal" && tags.iter().any(|t|t=="isp")})
}

pub(super) fn snapshot(body: &str, plan: &Plan, labels: &Labels) -> Result<Value, String> {
    let data: Value = serde_json::from_str(body).map_err(|_| INVALID)?;
    let list = data.get("connections").ok_or(INVALID)?;
    let items = if list.is_null() {
        &[][..]
    } else {
        list.as_array().ok_or(INVALID)?.as_slice()
    };
    let mut patterns = Patterns::default();
    let mut flows = Vec::with_capacity(items.len());
    for c in items {
        let meta = &c["metadata"];
        let get = |key: &str| meta[key].as_str().unwrap_or_default();
        let host = get("host").trim_end_matches('.').to_ascii_lowercase();
        let ip = get("destinationIP").parse::<IpAddr>().ok();
        let path = get("processPath");
        let dest = Destination {
            host: &host,
            ip,
            path,
        };
        let rule = identify(
            c["rule"].as_str().unwrap_or_default(),
            &dest,
            plan,
            &mut patterns,
        );
        let route = route(
            c["chains"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
            labels,
        );
        let (app, target) = identity(meta);
        let lane = channel(route["kind"].as_str().unwrap_or("unknown")).to_owned();
        let inlet = match get("type").split('/').next_back() {
            Some("app-tun") => "应用 TUN",
            Some("wininet") => "系统代理",
            Some("fixed") => "ISP 入口",
            Some("normal") => "常规入口",
            _ => "未知入口",
        };
        flows.push(
            json!({"app":app,"channel":lane,"host":target,"port":get("destinationPort"),
            "network":get("network").to_ascii_uppercase(),"inlet":inlet,"rule":rule,"route":route,
            "up":c["upload"].as_u64().unwrap_or(0),"down":c["download"].as_u64().unwrap_or(0)}),
        );
    }
    Ok(
        json!({"status":"running","flows":flows,"uploadTotal":data["uploadTotal"],"downloadTotal":data["downloadTotal"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox::{AppRule, BaseRule, DomainRule};

    #[test]
    fn snapshot_uses_connection_tags_and_only_display_fields() {
        let source = import::tests::profile();
        let labels = import::pool::Pool::new(&source).unwrap().labels(&source);
        let find = |prefix: &str| {
            labels
                .keys()
                .find(|s| s.starts_with(prefix) && labels[*s][0] == "Route B")
                .unwrap()
        };
        let body = json!({"connections":[
            {"metadata":{"host":"www.example.invalid","processPath":"/private/folder/browser","type":"mixed/normal",
             "network":"tcp","destinationPort":"443","sourceIP":"192.0.2.123"},
             "rule":"rule_set=nd-live-policy-0 => route(isp)", "chains":[find("path-"),"auto-x","nd-isp-chain","isp"]},
            {"metadata":{"host":"proxy.invalid"},"rule":"inbound=fixed => route(isp)","chains":[find("line-"),"proxy","isp"]},
            {"metadata":{"destinationIP":"10.2.0.1"},"rule":"ip_cidr=10.0.0.0/8 => route(oc-1)","chains":["oc-1"]}
        ]});
        let mut plan = Plan::default();
        plan.routing.as_mut().unwrap().rules.push(
            serde_json::from_value(
                json!({"name":"自定义","enabled":true,"suffix":["example.invalid"],"target":"isp"}),
            )
            .unwrap(),
        );
        let result = snapshot(&body.to_string(), &plan, &labels).unwrap();
        let flows = &result["flows"];
        assert_eq!(flows[0]["app"], "browser");
        assert_eq!(flows[0]["rule"]["detail"], "example.invalid");
        assert_eq!(flows[0]["route"]["hops"], json!(["Route B", "Private ISP"]));
        assert_eq!(
            flows[1]["route"],
            json!({"kind":"normal","hops":["Route B"],"bypass":true})
        );
        assert_eq!(flows[2]["route"]["kind"], "vpn");
        for secret in [
            "192.0.2.123",
            "/private/",
            "dummy-",
            "line-",
            "path-",
            "two.invalid",
            "ip_cidr",
        ] {
            assert!(!result.to_string().contains(secret))
        }
        assert!(snapshot("{}", &Plan::default(), &labels).is_err());
    }

    #[test]
    fn group_evidence_limits_matches_to_enabled_conditions_in_the_reported_slot() {
        let domain = |value: &str, enabled| DomainRule {
            kind: "suffix".into(),
            suffix: value.into(),
            target: "isp".into(),
            enabled,
        };
        let app = if cfg!(windows) { "chat.exe" } else { "chat" };
        let path = if cfg!(windows) {
            r"C:\Tools\chat.exe"
        } else {
            "/Applications/Chat.app/Contents/MacOS/chat"
        };
        let base = |slot, kind: &str, value: &str| BaseRule {
            slot,
            kind: kind.into(),
            value: value.into(),
            target: "direct".into(),
            enabled: true,
        };
        let plan = Plan {
            apps: vec![AppRule {
                path: app.into(),
                enabled: true,
                target: "normal".into(),
            }],
            domains: vec![
                domain("invalid", false),
                domain("ite.invalid", true),
                domain("site.invalid", true),
            ],
            base_rules: Some(vec![
                base(2, "full", "a.site.invalid"),
                base(4, "ip", "10.2.0.0/16"),
                base(5, "set", "geoip-cn"),
            ]),
            ..Plan::default()
        };
        let dest = Destination {
            host: "a.site.invalid",
            path,
            ip: Some("10.2.3.4".parse().unwrap()),
        };
        let id = |rule| identify(rule, &dest, &plan, &mut Patterns::default());
        assert_eq!(
            id("inbound=normal rule_set=nd-live-priority-isp => route(isp)")["index"],
            2
        );
        assert_eq!(id("rule_set=nd-live-pinned => route(isp)")["index"], 2);
        assert_eq!(
            id("rule_set=nd-live-apps-normal => route(proxy)")["detail"],
            app
        );
        assert_eq!(
            id("rule_set=nd-live-base-4-direct => route(direct)")["index"],
            1
        );
        assert_eq!(
            id("rule_set=geoip-cn && rule_set=nd-live-set-5-0-direct => route(direct)")["index"],
            2
        );
        let unresolved = id("rule_set=nd-live-base-3-direct => route(direct)");
        assert_eq!(unresolved["slot"], 3);
        assert!(unresolved.get("index").is_none());
        assert!(id("final").get("source").is_none());
    }
}
