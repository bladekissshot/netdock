//! Editable v2rayN conditions. Each slot refers to the original routing
//! predicate, so moving to the editor never promotes a late rule over an
//! earlier exclusion. Preserve native OR lists, DNS and post-resolve repeats.
use super::{
    action, array, ip_range, normalize_domains, string, BaseRule, Plan, Result, Snapshot, LAYOUT,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const FIELDS: [(&str, &str); 6] = [
    ("domain", "full"),
    ("domain_suffix", "suffix"),
    ("domain_keyword", "keyword"),
    ("domain_regex", "regex"),
    ("ip_cidr", "ip"),
    ("rule_set", "set"),
];
const INVALID: &str = "导入规则和模板不匹配，请核对 plan.json 的 baseRules，或从原模板恢复";
pub(super) fn field(kind: &str) -> Option<&'static str> {
    FIELDS.iter().find(|(_, k)| *k == kind).map(|(k, _)| *k)
}

pub fn materialize(snapshot: &Snapshot, plan: &mut Plan) -> Result<()> {
    if plan.base_rules.is_none() {
        plan.base_rules = Some(describe(&snapshot.template)?.0);
    }
    Ok(())
}

fn items(value: &Value) -> &[Value] {
    value
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(value))
}

pub(super) fn describe(t: &Value) -> Result<(Vec<BaseRule>, Vec<String>)> {
    let mut rows = Vec::new();
    let mut apps = Vec::new();
    for (slot, r) in array(&t["route"]["rules"])?.iter().enumerate() {
        if r["action"] == "resolve" {
            break;
        }
        let target = match r["outbound"].as_str() {
            Some("proxy") => "normal",
            Some("isp") => "isp",
            Some("direct") => "direct",
            _ if r["action"] == "reject" => "block",
            _ => continue,
        };
        let mut add = |kind: &str, value: &str| {
            rows.push(BaseRule {
                slot,
                kind: kind.into(),
                value: value.into(),
                target: target.into(),
                enabled: true,
            })
        };
        if let Some(paths) = r.get("process_path") {
            if target != "isp" {
                return Err(LAYOUT.into());
            }
            for path in items(paths) {
                apps.push(string(path)?.to_owned())
            }
        } else if r["inbound"] == json!(["fixed"]) {
            add("fixed", "fixed")
        } else if r["ip_is_private"] == true {
            add("private", "geoip:private")
        } else if r["network"] == json!(["udp"]) && r["port"] == json!([443]) {
            add("udp", "UDP 443")
        } else {
            for (key, kind) in FIELDS {
                if let Some(v) = r.get(key) {
                    for item in items(v) {
                        add(kind, string(item)?)
                    }
                }
            }
        }
    }
    Ok((rows, apps))
}

// Only expose routing conditions, never subscription or endpoint objects.
pub(super) fn archive(raw: &[Value]) -> Vec<Value> {
    raw.iter().enumerate().map(|(idx,scheme)|{
        let name=scheme["name"].as_str().filter(|s|!s.is_empty() && !s.contains("://") && !s.contains('@'))
            .map(|s|s.chars().take(72).collect::<String>()).unwrap_or_else(||format!("方案 {}",idx+1));
        let rows:Vec<_>=scheme["rules"].as_array().into_iter().flatten().enumerate().flat_map(|(n,r)|{
            let target=match r["OutboundTag"].as_str(){
                Some("proxy")=>"normal",Some("direct")=>"direct",Some("block")=>"block",
                _ if scheme["active"]==true=>"isp",_=>"custom"
            };
            let mut entries=vec![];
            let mut emit=|kind:&str,text:String|entries.push(json!({"slot":n,"kind":kind,"value":text,"target":target,"enabled":r["Enabled"]!=false}));
            for (key,kind) in [("Domain","legacy"),("Ip","ip"),("Process","app"),("InboundTag","tag"),("Protocol","protocol")]{
                if let Some(value)=r.get(key){
                    for entry in items(value).iter().filter_map(Value::as_str).filter(|s|!s.is_empty()){
                        emit(kind,entry.to_owned());
                    }
                }
            }
            if let Some(port)=r["Port"].as_str().filter(|s|!s.is_empty()){
                emit("port",format!("{} {}",r["Network"].as_str().unwrap_or_default().to_uppercase(),port).trim().to_string());
            }
            entries
        }).collect();
        json!({"name":name,"active":scheme["active"]==true,"rows":rows})
    }).collect()
}

fn predicate(r: &Value) -> Value {
    let mut v = r.clone();
    if let Some(obj) = v.as_object_mut() {
        for k in ["outbound", "server", "action"] {
            obj.remove(k);
        }
    }
    v
}

fn checks(row: &BaseRule, original: &[&BaseRule]) -> Result<()> {
    action(&row.target)?;
    let same = original
        .iter()
        .any(|r| r.kind == row.kind && r.value == row.value);
    if same {
        return Ok(());
    }
    if !original.iter().any(|r| r.kind == row.kind) {
        return Err(INVALID.into());
    }
    // Newly typed values must meet the same constraints as custom rules.
    // Original literals (including repeated or star-prefixed keywords) survive.
    if row.kind == "ip" {
        ip_range(&row.value)?;
        return Ok(());
    }
    if !matches!(row.kind.as_str(), "full" | "suffix" | "keyword" | "regex") {
        return Err(INVALID.into());
    }
    let mut plan = Plan::default();
    plan.domains.push(super::super::DomainRule {
        suffix: row.value.clone(),
        target: row.target.clone(),
        kind: row.kind.clone(),
        enabled: true,
    });
    normalize_domains(&mut plan)?;
    if plan.domains[0].suffix != row.value || plan.domains[0].kind != row.kind {
        return Err("请填写规范的匹配条件".into());
    }
    Ok(())
}

fn rebuild(source: &Value, rows: &[&BaseRule]) -> Result<Vec<Value>> {
    // Changed predicates are emitted in list order. An empty group drops a
    // rule entirely; never leave behind an unconditional outbound.
    let mut result = Vec::new();
    for row in rows.iter().filter(|r| r.enabled) {
        let mut rule = action(&row.target)?;
        if let Some(key) = field(&row.kind) {
            rule[key] = json!([row.value]);
        } else {
            let mut conditions = predicate(source);
            conditions
                .as_object_mut()
                .ok_or(INVALID)?
                .extend(rule.as_object().ok_or(INVALID)?.clone());
            rule = conditions;
        }
        result.push(rule);
    }
    Ok(result)
}

pub(super) fn apply(
    cfg: &mut Value,
    plan: &Plan,
    mut live: Option<&mut super::live::Sets>,
) -> Result<()> {
    let (original, _) = describe(cfg)?;
    let rows = plan.base_rules.as_ref().unwrap_or(&original);
    if rows == &original && live.is_none() {
        return Ok(());
    }
    if rows.len() > 10000 || rows.windows(2).any(|pair| pair[0].slot > pair[1].slot) {
        return Err(INVALID.into());
    }
    let mut slots = BTreeMap::<usize, Vec<&BaseRule>>::new();
    for row in &original {
        slots.entry(row.slot).or_default().push(row)
    }
    let mut edited = BTreeMap::<usize, Vec<&BaseRule>>::new();
    for row in rows {
        let before = slots.get(&row.slot).ok_or(INVALID)?;
        checks(row, before)?;
        edited.entry(row.slot).or_default().push(row);
    }
    let mut replacements = Vec::new();
    let native = array(&cfg["route"]["rules"])?;
    for (slot, group) in slots {
        let next = edited.remove(&slot).unwrap_or_default();
        if group == next && live.is_none() {
            continue;
        }
        // The fixed listener is the app-rule insertion point and must never
        // lose its ISP binding. Private IPs are a corporate safety boundary.
        if group
            .iter()
            .any(|x| matches!(x.kind.as_str(), "private" | "fixed"))
        {
            if group == next {
                continue;
            }
            return Err(INVALID.into());
        }
        let old = &native[slot];
        if old.as_object().ok_or(INVALID)?.keys().any(|k| {
            !matches!(k.as_str(), "outbound" | "action" | "port" | "network")
                && !FIELDS.iter().any(|(f, _)| f == k)
        }) || (old.get("port").is_some() || old.get("network").is_some())
            && group[0].kind != "udp"
        {
            if group == next {
                continue;
            }
            return Err("含复合条件的规则请在模板中编辑".into());
        }
        let new = match live.as_deref_mut() {
            Some(sets) => sets.base(slot, &group, &next, predicate(old))?,
            None => rebuild(old, &next)?,
        };
        replacements.push((slot, old.clone(), predicate(old), new));
    }
    let mut route = Vec::new();
    let mut resolved = false;
    for (index, r) in native.iter().enumerate() {
        if r["action"] == "resolve" {
            resolved = true
        }
        if let Some((_, _, _, new)) = replacements
            .iter()
            .find(|(slot, old, _, _)| *slot == index || (resolved && old == r))
        {
            route.extend(new.iter().cloned());
        } else {
            route.push(r.clone())
        }
    }
    let remote = &cfg["dns"]["final"];
    let direct = array(&cfg["dns"]["servers"])?
        .iter()
        .find(|s| s["type"] == "https" && s.get("detour").is_none())
        .ok_or(LAYOUT)?;
    let mut dns = Vec::new();
    for r in array(&cfg["dns"]["rules"])? {
        if let Some((_, _, _, new)) = replacements
            .iter()
            .find(|(_, _, pred, _)| r.get("server").is_some() && *pred == predicate(r))
        {
            for item in new {
                let mut entry = predicate(item);
                match item["outbound"].as_str() {
                    Some("direct") => entry["server"] = direct["tag"].clone(),
                    Some("proxy" | "isp") => entry["server"] = remote.clone(),
                    _ => entry["action"] = json!("reject"),
                }
                dns.push(entry)
            }
        } else {
            dns.push(r.clone())
        }
    }
    cfg["route"]["rules"] = Value::Array(route);
    cfg["dns"]["rules"] = Value::Array(dns);
    Ok(())
}
