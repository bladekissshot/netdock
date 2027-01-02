//! Stable route actions, with mutable predicates in local sing-box rule sets.
//! Keep the inline representation for validation and rollback. Only the
//! running core receives the session's file-backed representation.
use super::{action, pattern, routes::field, BaseRule, Plan, Result, LAYOUT};
use serde_json::{json, Value};

const TARGETS: [&str; 4] = ["block", "isp", "normal", "direct"];
pub(crate) const DIRECT: &str = "nd-live-direct";
pub(crate) const GLOBAL: &str = "nd-live-global";
pub(crate) const AAAA: &str = "nd-live-aaaa";
pub(crate) const OFFICE: &str = "nd-live-office";
pub(crate) const ALLOWED: &str = "nd-live-allowed";
pub(crate) const PINNED: &str = "nd-live-pinned";

#[derive(Default)]
pub(crate) struct Sets(Vec<Value>);

impl Sets {
    pub(crate) fn add(&mut self, tag: &str, mut rules: Vec<Value>) {
        // Inline sets require at least one predicate. This RE2 expression
        // cannot match, including when the destination is an IP address.
        if rules.is_empty() {
            rules.push(json!({"domain_regex":["a^"]}));
        }
        self.0
            .push(json!({"type":"inline","tag":tag,"rules":rules}));
    }

    pub(crate) fn install(mut self, cfg: &mut Value, plan: &Plan) -> Result<()> {
        for (name, on) in [
            (DIRECT, plan.route_mode == "direct"),
            (GLOBAL, plan.route_mode == "global"),
            (AAAA, plan.ipv6_mode != super::super::Ipv6Mode::Native),
        ] {
            self.add(name, vec![json!({"domain_regex":["a^"],"invert":on})]);
        }
        let mut sites = Vec::new();
        for d in plan.domains.iter().filter(|d| {
            plan.routing.as_ref().is_some_and(|r| r.pin_isp_sites)
                && d.enabled
                && d.target == "isp"
                && matches!(d.kind.as_str(), "suffix" | "full")
        }) {
            sites.push(json!({(field(&d.kind).ok_or(LAYOUT)?):[d.suffix]}));
        }
        self.add(PINNED, sites);
        cfg["route"]["rule_set"]
            .as_array_mut()
            .ok_or(LAYOUT)?
            .extend(self.0);
        Ok(())
    }

    // The first matching predicate wins even across different outbounds.
    // Split at run boundaries to keep the logical expression shallow. The
    // right half may win only when the entire left half missed.
    fn first(runs: &[(&str, Vec<Value>)], target: &str) -> Option<Value> {
        if !runs.iter().any(|(t, _)| *t == target) {
            return None;
        }
        if runs.len() == 1 {
            return Some(json!({"type":"logical","mode":"or","rules":runs[0].1}));
        }
        let (left, right) = runs.split_at(runs.len() / 2);
        let earlier = Self::first(left, target);
        let Some(later) = Self::first(right, target) else {
            return earlier;
        };
        let excluded: Vec<_> = left.iter().flat_map(|(_, items)| items).collect();
        let fallback = json!({"type":"logical","mode":"and","rules":[
            {"type":"logical","mode":"or","rules":excluded,"invert":true},later
        ]});
        Some(match earlier {
            Some(rule) => json!({"type":"logical","mode":"or","rules":[rule,fallback]}),
            None => fallback,
        })
    }

    fn ordered(&mut self, name: &str, entries: Vec<(&str, Value)>) -> Result<Vec<Value>> {
        let mut runs: Vec<(&str, Vec<Value>)> = vec![];
        for (target, condition) in entries {
            action(target)?;
            if let Some((last, items)) = runs.last_mut() {
                if *last == target {
                    items.push(condition);
                    continue;
                }
            }
            runs.push((target, vec![condition]));
        }
        let mut result = vec![];
        for target in TARGETS {
            let rules = if runs.len() == 1 && runs[0].0 == target {
                runs[0].1.clone()
            } else {
                Self::first(&runs, target).into_iter().collect()
            };
            let tag = format!("nd-live-{name}-{target}");
            self.add(&tag, rules);
            let mut route = action(target)?;
            route["rule_set"] = json!([tag]);
            result.push(route);
        }
        Ok(result)
    }

    pub(super) fn priority(
        &mut self,
        plan: &Plan,
        direct: &Value,
        remote: &Value,
    ) -> Result<(Vec<Value>, Vec<Value>)> {
        let mut entries = Vec::new();
        let mut domains = Vec::new();
        if !matches!(plan.route_mode.as_str(), "global" | "direct" | "rule") {
            return Err("不支持的路由模式".into());
        }
        for d in plan
            .domains
            .iter()
            .filter(|d| d.enabled && plan.route_mode == "rule")
        {
            let cond = json!({(field(&d.kind).ok_or(LAYOUT)?):[d.suffix]});
            entries.push((d.target.as_str(), cond.clone()));
            if d.kind != "ip" {
                domains.push((d.target.as_str(), cond));
            }
        }
        let mut routes = vec![json!({"inbound":["normal"],"rule_set":[GLOBAL],"outbound":"proxy"})];
        for mut rule in self.ordered("priority", entries)? {
            if plan.tun {
                let mut browser = rule.clone();
                browser["inbound"] = json!(["app-tun", "wininet"]);
                browser["process_path_regex"] = json!(plan.participants()?);
                routes.push(browser);
            }
            rule["inbound"] =
                if cfg!(target_os = "macos") && plan.tun && rule["outbound"] == "direct" {
                    json!(["normal", "app-tun"])
                } else {
                    json!(["normal"])
                };
            routes.push(rule);
        }
        let mut dns = self.ordered("dns", domains)?;
        for rule in &mut dns {
            rule["inbound"] = json!(["normal"]);
            if let Some(out) = rule.as_object_mut().unwrap().remove("outbound") {
                rule["server"] = if out == "direct" { direct } else { remote }.clone();
            }
        }
        dns.insert(
            0,
            json!({"inbound":["normal"],"rule_set":[GLOBAL],"server":remote}),
        );
        Ok((routes, dns))
    }

    pub(super) fn apps(&mut self, plan: &Plan) -> Result<Vec<Value>> {
        let mut apps = vec![];
        let mut allowed = vec![];
        for a in plan.apps.iter().filter(|a| a.enabled) {
            let cond = json!({"process_path_regex":[pattern(&a.path)?]});
            if a.target != "direct" {
                allowed.push(cond.clone());
            }
            apps.push((a.target.as_str(), cond));
        }
        self.add(ALLOWED, allowed);
        self.ordered("apps", apps)
    }

    pub(super) fn base(
        &mut self,
        slot: usize,
        original: &[&BaseRule],
        rows: &[&BaseRule],
        old: Value,
    ) -> Result<Vec<Value>> {
        let mut result = vec![];
        if original.iter().any(|r| r.kind != "set") {
            let mut entries = vec![];
            for row in rows.iter().filter(|r| r.enabled && r.kind != "set") {
                let cond = if row.kind == "udp" {
                    old.clone()
                } else {
                    json!({(field(&row.kind).ok_or(LAYOUT)?):[row.value]})
                };
                entries.push((row.target.as_str(), cond));
            }
            result = self.ordered(&format!("base-{slot}"), entries)?;
        }
        // A source rule set cannot reference another rule set. Keep the
        // original pinned SRS in place and gate each action independently.
        for (i, set) in original.iter().filter(|r| r.kind == "set").enumerate() {
            let active = rows
                .iter()
                .find(|r| r.enabled && r.kind == "set" && r.value == set.value);
            for target in TARGETS {
                let tag = format!("nd-live-set-{slot}-{i}-{target}");
                self.add(&tag, vec![json!({"domain_regex":["a^"],"invert":active.is_some_and(|r|r.target == target)})]);
                let mut rule = action(target)?;
                rule["type"] = json!("logical");
                rule["mode"] = json!("and");
                rule["rules"] = json!([{"rule_set":[set.value]},{"rule_set":[tag]}]);
                result.push(rule);
            }
        }
        Ok(result)
    }
}
