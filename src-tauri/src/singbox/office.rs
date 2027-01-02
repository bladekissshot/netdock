//! A Direct dialer inherits auto_detect_interface and can bypass Windows
//! split routes. Only destinations covered by OC get an explicit binding.
use super::{import, system::VpnRoutes, Plan};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const INVALID: &str = "无法安装 OpenConnect 分流规则";
const DNS: &str = "oc-local";

pub(super) fn candidates(plan: &Plan, suffixes: &[String], company: &str) -> Value {
    let mut exact = BTreeSet::new();
    let mut suffixes: BTreeSet<_> = suffixes.iter().cloned().collect();
    for raw in plan
        .bypass
        .as_deref()
        .unwrap_or_default()
        .split(';')
        .chain([company])
    {
        let wildcard = raw.strip_prefix("*.");
        let Ok(name) = import::suffix(wildcard.unwrap_or(raw)) else {
            continue;
        };
        if wildcard.is_some() && name.contains('.') {
            suffixes.insert(name);
        } else if wildcard.is_none() {
            exact.insert(name);
        }
    }
    // Explicit locally resolved destinations also need the VPN prefix check
    // before falling through to their configured public exit.
    for rule in plan
        .policies()
        .iter()
        .filter(|r| r.enabled && (r.target == super::Exit::Oc || r.dns == super::Resolver::Local))
    {
        exact.extend(rule.domain.iter().cloned());
        suffixes.extend(rule.suffix.iter().cloned());
    }
    // Bare intranet hostnames also need the Windows DNS search list.
    json!({"domain":exact,"domain_suffix":suffixes,"domain_regex":["^[A-Za-z][A-Za-z0-9_-]*$"]})
}

pub(super) fn install(
    cfg: &mut Value,
    plan: &Plan,
    vpn: &VpnRoutes,
    suffixes: &[String],
    company: &str,
) -> Result<(), String> {
    let mut priority = Vec::new();
    let mut routes = Vec::new();
    if !vpn.office.is_empty() {
        let mut lookup = if cfg["route"]["rule_set"]
            .as_array()
            .is_some_and(|a| a.iter().any(|s| s["tag"] == import::live::OFFICE))
        {
            json!({"rule_set":[import::live::OFFICE]})
        } else {
            candidates(plan, suffixes, company)
        };
        lookup["server"] = json!(DNS);
        cfg["dns"]["servers"]
            .as_array_mut()
            .ok_or(INVALID)?
            .push(json!({"tag":DNS,"type":"local"}));
        cfg["dns"]["rules"]
            .as_array_mut()
            .ok_or(INVALID)?
            .insert(0, lookup.clone());
        // CONNECT carries a name, not an IP. Resolve only these candidates
        // early; a public answer still falls through to the usual policy.
        lookup["action"] = json!("resolve");
        priority.push(lookup);

        let mut groups = BTreeMap::new();
        for (i, (alias, prefixes)) in vpn.office.iter().enumerate() {
            let tag = format!("oc-{i}");
            cfg["outbounds"].as_array_mut().ok_or(INVALID)?.push(json!({
                "type":"direct", "tag":tag, "bind_interface":alias,
                "domain_resolver":{"server":DNS}
            }));
            for cidr in prefixes {
                // If two OC adapters overlap, prefer the more specific prefix.
                let bits = cidr
                    .split_once('/')
                    .and_then(|(_, n)| n.parse::<u8>().ok())
                    .ok_or(INVALID)?;
                let order = if vpn.office.len() == 1 { 0 } else { bits };
                groups
                    .entry((std::cmp::Reverse(order), tag.clone()))
                    .or_insert_with(Vec::new)
                    .push(cidr);
            }
        }
        for ((_, outbound), prefixes) in groups {
            routes.push(json!({"ip_cidr":prefixes,"outbound":outbound}));
        }
        priority.extend_from_slice(&routes);
    }
    if plan.tun {
        priority.push(
            json!({"inbound":["wininet","normal"],"ip_cidr":vpn.exclude,"outbound":"direct"}),
        );
    }
    let rules = cfg["route"]["rules"].as_array_mut().ok_or(INVALID)?;
    // Keep TUN gateway DNS and the core's UDP loop guard first. All four
    // entrances must consult OC before app, fixed ISP or private-IP rules.
    let at = if plan.tun {
        rules
            .iter()
            .position(|r| {
                r["action"] == "reject"
                    && r["method"] == "drop"
                    && r["inbound"] == json!(["app-tun"])
            })
            .ok_or(INVALID)?
            + 1
    } else {
        1
    };
    if !routes.is_empty() {
        // Imported policies can resolve additional domains later.
        for index in (at..rules.len()).rev() {
            if rules[index]["action"] == "resolve" {
                rules.splice(index + 1..index + 1, routes.iter().cloned());
            }
        }
    }
    rules.splice(at..at, priority);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "dns":{"rules":[{"server":"isp"}],"servers":[]},
            "route":{"auto_detect_interface":true,"rules":[
                {"action":"hijack-dns"},
                {"inbound":["app-tun"],"action":"reject","method":"drop"},
                {"inbound":["fixed"],"outbound":"isp"},
                {"action":"resolve"},
                {"ip_is_private":true,"outbound":"direct"}
            ]}
        })
    }

    #[test]
    fn office_requires_an_oc_prefix_and_preserves_public_fallbacks() {
        let plan = Plan {
            tun: true,
            bypass: Some("*.corp.invalid;staff.test;10.*;<local>;*.bad-*;127.0.0.1".into()),
            ..Default::default()
        };
        let mut vpn = VpnRoutes {
            exclude: vec!["10.1.0.0/16".into(), "172.16.0.0/16".into()],
            ..Default::default()
        };
        vpn.office
            .insert("Company VPN".into(), vec!["10.1.0.0/16".into()]);
        let mut cfg = fixture();
        install(
            &mut cfg,
            &plan,
            &vpn,
            &["example.invalid".into()],
            "api.test",
        )
        .unwrap();
        let rules = &cfg["route"]["rules"];
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[1]["method"], "drop");
        assert_eq!(rules[2]["action"], "resolve");
        assert_eq!(rules[2]["domain"], json!(["api.test", "staff.test"]));
        assert_eq!(
            rules[2]["domain_suffix"],
            json!(["corp.invalid", "example.invalid"])
        );
        assert_eq!(rules[2]["server"], DNS);
        assert_eq!(
            cfg["dns"]["rules"][0]["domain_suffix"],
            rules[2]["domain_suffix"]
        );
        assert_eq!(cfg["dns"]["servers"][0]["type"], "local");
        assert_eq!(
            rules[3],
            json!({"ip_cidr":["10.1.0.0/16"],"outbound":"oc-0"})
        );
        assert_eq!(rules[4]["outbound"], "direct");
        assert_eq!(rules[5]["outbound"], "isp");
        assert_eq!(rules[6]["action"], "resolve");
        assert_eq!(rules[7], rules[3]);
        assert_eq!(cfg["outbounds"][1]["bind_interface"], "Company VPN");
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
        assert!(cfg["outbounds"][0].get("bind_interface").is_none());
    }

    #[test]
    fn no_oc_does_not_bind_any_other_vpn() {
        let mut cfg = fixture();
        let vpn = VpnRoutes {
            exclude: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        install(
            &mut cfg,
            &Plan::default(),
            &vpn,
            &["example.invalid".into()],
            "",
        )
        .unwrap();
        assert_eq!(cfg, fixture());
    }

    #[test]
    fn longest_prefix_wins_between_oc_adapters_even_without_tun() {
        let mut cfg = fixture();
        let mut vpn = VpnRoutes::default();
        vpn.office.insert("A".into(), vec!["10.1.0.0/16".into()]);
        vpn.office.insert("B".into(), vec!["10.1.2.3/32".into()]);
        install(&mut cfg, &Plan::default(), &vpn, &[], "").unwrap();
        let rules = &cfg["route"]["rules"];
        assert_eq!(rules[2]["outbound"], "oc-1");
        assert_eq!(rules[3]["outbound"], "oc-0");
    }
}
