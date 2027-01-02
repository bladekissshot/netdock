//! Compile the user's ordered rules. Only conditions are user input. Outbound
//! tags, resolver definitions and sing-box actions are constructed here.
use super::{
    import::{self, live, pool::ISP_CHAIN},
    system, Exit, Link, Plan, PolicyRule, Resolver, Stage,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const INVALID: &str = "请检查分流规则条件和出口";
const LOCAL: &str = "nd-local";
const LOCAL_DNS: &str = "nd-local-dns";

impl PolicyRule {
    fn processes(&self, linked: Option<Link>) -> Result<Vec<String>, String> {
        let mut paths = self.process_regex.clone();
        for name in &self.process {
            paths.push(import::pattern(name)?)
        }
        if linked == Some(Link::Isp) {
            paths.extend(self.isp_process_regex.iter().cloned());
        }
        Ok(paths)
    }

    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.len() > 256
            || self.name.chars().any(char::is_control)
            || self
                .inbound
                .iter()
                .any(|s| !matches!(s.as_str(), "normal" | "fixed" | "app-tun" | "wininet"))
            || !matches!(self.network.as_str(), "" | "tcp" | "udp")
            || self.ports.contains(&0)
            || self.strict && self.target != Exit::Isp
            || self.private_direct && self.target == Exit::Oc
            || !self.isp_process_regex.is_empty()
                && (self.target != Exit::Linked
                    || self.process_regex.is_empty() && self.process.is_empty())
            || self.direct_mode && self.target != Exit::Direct
            || self.target == Exit::Rules
                && !(self.domain.is_empty()
                    && self.suffix.is_empty()
                    && self.regex.is_empty()
                    && self.cidr.is_empty()
                    && self.inbound.is_empty()
                    && self.network.is_empty()
                    && self.ports.is_empty())
        {
            return Err(INVALID.into());
        }
        let has_process = !self.process_regex.is_empty() || !self.process.is_empty();
        if !has_process
            && self.domain.is_empty()
            && self.suffix.is_empty()
            && self.regex.is_empty()
            && self.cidr.is_empty()
            && self.inbound.is_empty()
        {
            return Err("规则至少需要应用、目标或入口，不能意外接管所有连接".into());
        }
        for s in self.domain.iter().chain(&self.suffix) {
            if import::suffix(s)? != *s {
                return Err("域名请使用小写主机名".into());
            }
        }
        for s in &self.cidr {
            import::ip_range(s)?;
        }
        for s in self
            .process_regex
            .iter()
            .chain(&self.isp_process_regex)
            .chain(&self.regex)
        {
            if s.is_empty()
                || s.len() > 2048
                || regex::RegexBuilder::new(s)
                    .size_limit(1024 * 1024)
                    .build()
                    .is_err()
            {
                return Err("进程或域名正则无效".into());
            }
        }
        for range in &self.sniff_ranges {
            let valid = range
                .split_once(':')
                .and_then(|(a, b)| Some((a.parse::<u16>().ok()?, b.parse::<u16>().ok()?)));
            if !matches!(valid,Some((a,b)) if a>0 && a<=b) {
                return Err("识别端口范围无效".into());
            }
        }
        if self.sniff && !has_process {
            return Err("按进程识别主机名需要指定进程".into());
        }
        Ok(())
    }

    fn outbound(&self) -> Option<&'static str> {
        match self.target {
            Exit::Isp if self.strict => Some(ISP_CHAIN),
            Exit::Direct if self.dns == Resolver::Local => Some(LOCAL),
            target => target.tag(),
        }
    }
}

fn resolver(cfg: &mut Value, tag: &str, detour: &str) -> Result<(), String> {
    let servers = cfg["dns"]["servers"].as_array_mut().ok_or(INVALID)?;
    let mut server = servers
        .iter()
        .find(|s| s["type"] == "https" && s["detour"] == "proxy")
        .or_else(|| servers.iter().find(|s| s["type"] == "https"))
        .cloned()
        .ok_or("未找到可用的 HTTPS DNS")?;
    server["tag"] = json!(tag);
    server["detour"] = json!(detour);
    servers.push(server);
    cfg["dns"]["independent_cache"] = json!(true);
    Ok(())
}

fn predicate(r: &PolicyRule, paths: &[String]) -> Value {
    let mut p = json!({});
    for (field, values) in [
        ("process_path_regex", paths),
        ("domain", &r.domain),
        ("domain_suffix", &r.suffix),
        ("domain_regex", &r.regex),
        ("ip_cidr", &r.cidr),
    ] {
        if !values.is_empty() {
            p[field] = json!(values)
        }
    }
    p
}

fn gate(sets: &mut live::Sets, tag: &str, mut p: Value, inbound: &[String]) -> Value {
    if p == json!({}) {
        p = json!({"domain_regex":["a^"],"invert":true});
    }
    sets.add(tag, vec![p]);
    let mut rule = json!({"rule_set":[tag]});
    if !inbound.is_empty() {
        rule["inbound"] = json!(inbound)
    }
    rule
}

fn reject(mut p: Value) -> Value {
    p["network"] = json!("udp");
    p["port"] = json!(443);
    p["action"] = json!("reject");
    p
}

// Keep the process guard independent of the destination predicate so that
// private traffic never needs to be sniffed to decide whether to bypass.
fn conditions(
    r: &PolicyRule,
    plan: &Plan,
    sets: &mut live::Sets,
    i: usize,
    tag: &str,
) -> Result<(Vec<Value>, Value), String> {
    let paths = r.processes(plan.linked())?;
    let mut cond = predicate(r, &paths);
    let mut group = Vec::new();
    if r.private_direct {
        let mut private = gate(
            sets,
            &format!("nd-live-private-{i}"),
            if paths.is_empty() {
                cond.clone()
            } else {
                json!({"process_path_regex":paths})
            },
            &r.inbound,
        );
        private["ip_is_private"] = json!(true);
        private["outbound"] = json!("direct");
        group.push(private);
    }
    if r.sniff {
        let mut source = gate(
            sets,
            &format!("nd-live-sniff-{i}"),
            json!({"process_path_regex":paths}),
            &r.inbound,
        );
        source["port"] = json!([80, 443]);
        if !r.sniff_ranges.is_empty() {
            source["port_range"] = json!(r.sniff_ranges)
        }
        group.push(json!({"type":"logical","mode":"and","rules":[source,{"domain_regex":[".+"],"invert":true}],
                "action":"sniff","sniffer":["http","tls","quic"],"timeout":"500ms"}));
    }
    if r.direct_mode && plan.route_mode != "direct" {
        cond = json!({"domain_regex":["a^"]})
    }
    let mut p = gate(sets, tag, cond, &r.inbound);
    if r.reject_quic {
        group.push(reject(p.clone()));
    }
    if !r.network.is_empty() {
        p["network"] = json!(r.network)
    }
    if !r.ports.is_empty() {
        p["port"] = json!(r.ports)
    }
    Ok((group, p))
}

pub(super) fn install(cfg: &mut Value, plan: &Plan, sets: &mut live::Sets) -> Result<(), String> {
    if plan.routing.as_ref().is_some_and(|r| {
        !r.region.is_empty()
            && (r.region.len() != 2 || !r.region.bytes().all(|c| c.is_ascii_uppercase()))
    }) {
        return Err("出口地区请填写两个大写英文字母或留空".into());
    }
    let rules = plan.policies();
    if rules.len() > 256 || serde_json::to_vec(rules).map_err(|_| INVALID)?.len() > 512 * 1024 {
        return Err("组合规则过多或内容过长".into());
    }
    if let Some(link) = plan.linked() {
        let selected = if link == Link::Isp { "isp" } else { "proxy" };
        cfg["outbounds"]
            .as_array_mut()
            .ok_or(INVALID)?
            .push(json!({"type":"selector","tag":"nd-provider",
            "outbounds":["isp","proxy"],"default":selected,"interrupt_exist_connections":true}));
    }
    let local = import::direct_resolver(cfg)
        .and_then(|s| s["tag"].as_str())
        .ok_or(INVALID)?
        .to_owned();
    let mut dns = Vec::new();
    let mut early = Vec::new();
    let mut late = Vec::new();
    let mut resolvers = BTreeSet::new();
    let mut local_dns = false;
    let mut local_out = false;
    for (i, r) in rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        r.validate()
            .map_err(|e| format!("第 {} 条组合规则：{e}", i + 1))?;
        if r.target == Exit::Rules {
            continue;
        }
        let tag = format!("nd-live-policy-{i}");
        let (mut group, mut p) = conditions(r, plan, sets, i, &tag)?;
        let out = r.outbound();
        if r.dns != Resolver::Inherit || r.target == Exit::Oc {
            let mut lookup = json!({"rule_set":[tag]});
            // An inlet-only rule must not become a global DNS catch-all.
            if !r.inbound.is_empty() && !r.shared_dns {
                lookup["inbound"] = json!(r.inbound);
            }
            if r.target == Exit::Block {
                lookup["action"] = json!("reject")
            } else if r.dns == Resolver::Local || r.target == Exit::Oc {
                local_dns = true;
                lookup["server"] = json!(LOCAL_DNS);
            } else if r.target == Exit::Direct {
                lookup["server"] = json!(local)
            } else {
                let out = out.ok_or(INVALID)?;
                let name = format!("nd-dns-{out}");
                if resolvers.insert(out) {
                    resolver(cfg, &name, out)?;
                }
                lookup["server"] = json!(name);
            }
            dns.push(lookup);
        }
        if r.target == Exit::Oc {
            // office::install repeats the bound, longest-prefix routes after
            // resolve. If no VPN owns the address, never leak it to another exit.
            let mut resolve = p.clone();
            resolve["action"] = json!("resolve");
            resolve["server"] = json!(LOCAL_DNS);
            group.push(resolve);
        }
        if let Some(tag) = out {
            p["outbound"] = json!(tag)
        } else {
            p["action"] = json!("reject")
        }
        local_out |= out == Some(LOCAL);
        group.push(p);
        match r.stage {
            Stage::Early => early.extend(group),
            Stage::Both if plan.tun => {
                early.extend_from_slice(&group);
                late.extend(group)
            }
            Stage::Both => early.extend(group),
            Stage::After => late.extend(group),
        }
    }
    if local_dns {
        cfg["dns"]["servers"]
            .as_array_mut()
            .ok_or(INVALID)?
            .push(json!({"type":"local","tag":LOCAL_DNS}));
    }
    if local_out {
        cfg["outbounds"]
            .as_array_mut()
            .ok_or(INVALID)?
            .push(json!({"type":"direct","tag":LOCAL,"domain_resolver":{"server":LOCAL_DNS}}));
    }
    let mut prefix = vec![
        json!({"inbound":["app-tun"],"ip_cidr":[format!("{}/32",system::TUN_PEER),"fdfe:dcba:9876::2/128"],"port":53,"action":"hijack-dns"}),
    ];
    if plan.tun {
        prefix.push(super::manage::udp_reentry_guard());
    }
    prefix.extend(early);
    if plan.tun {
        prefix.push(json!({"type":"logical","mode":"and","rules":[
            {"inbound":["app-tun","wininet"]},{"process_path_regex":plan.participants()?,"invert":true},
            {"rule_set":[live::ALLOWED],"invert":true}],"outbound":"direct"}));
        dns.push(json!({"inbound":["app-tun"],"server":local}));
    }
    prefix.push(json!({"type":"logical","mode":"and","rules":[
        {"inbound":["app-tun"],"port":[80,443]},{"ip_is_private":true,"invert":true}
    ],"action":"sniff","sniffer":["http","tls","quic"],"timeout":"500ms"}));
    if plan.routing.as_ref().is_some_and(|r| r.pin_isp_sites) {
        let p = json!({"rule_set":[live::PINNED]});
        let name = "nd-dns-isp";
        if resolvers.insert("isp") {
            resolver(cfg, name, "isp")?;
        }
        dns.push(json!({"rule_set":[live::PINNED],"server":name}));
        late.extend([
            reject(p),
            json!({"rule_set":[live::PINNED],"outbound":"isp"}),
        ]);
    }
    prefix.extend(late);
    cfg["route"]["find_process"] = json!(true);
    cfg["route"]["rules"]
        .as_array_mut()
        .ok_or(INVALID)?
        .splice(..0, prefix);
    cfg["dns"]["rules"]
        .as_array_mut()
        .ok_or(INVALID)?
        .splice(..0, dns);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox::{office, Routing};

    fn fixture() -> Value {
        json!({"dns":{"servers":[{"type":"https","tag":"local","server":"127.0.0.1"},{"type":"https","tag":"remote","detour":"proxy","server":"127.0.0.1"}],"rules":[]},
            "outbounds":[], "route":{"rules":[],"rule_set":[]}})
    }
    fn plan(rules: Value) -> Plan {
        Plan {
            routing: Some(Routing {
                rules: serde_json::from_value(rules).unwrap(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
    fn render(plan: &Plan) -> Result<Value, String> {
        let mut cfg = fixture();
        let mut sets = live::Sets::default();
        install(&mut cfg, plan, &mut sets)?;
        sets.install(&mut cfg, plan)?;
        Ok(cfg)
    }

    #[test]
    fn fresh_profile_does_not_select_processes_or_sites() {
        let p = Plan::default();
        assert!(p.policies().is_empty() && !p.switch_enabled() && p.region().is_none());
        let cfg = render(&p).unwrap();
        assert_eq!(cfg["outbounds"], json!([]));
        assert_eq!(cfg["dns"]["rules"], json!([]));
        assert!(!cfg.to_string().contains("nd-live-policy"));
        assert_eq!(p.participants().unwrap(), ["a^"]);
    }

    #[test]
    fn strict_and_switchable_use_distinct_resolvers_and_transports() {
        let p = plan(json!([
            {"name":"one","enabled":true,"target":"isp","suffix":["a.invalid"],"dns":"exit","strict":true,"rejectQuic":true},
            {"name":"two","enabled":true,"target":"isp","suffix":["b.invalid"],"dns":"exit"},
            {"name":"off","target":"direct","suffix":["never.invalid"]}
        ]));
        let cfg = render(&p).unwrap();
        let r = &cfg["route"]["rules"];
        assert_eq!(r[1]["action"], "reject");
        assert_eq!(r[1]["port"], 443);
        assert_eq!(r[2]["outbound"], ISP_CHAIN);
        assert_eq!(r[3]["outbound"], "isp");
        for i in 0..2 {
            assert_eq!(cfg["dns"]["servers"][2 + i]["detour"], r[2 + i]["outbound"]);
            assert_eq!(cfg["dns"]["rules"][i]["rule_set"], r[2 + i]["rule_set"]);
        }
        assert!(!cfg.to_string().contains("never.invalid"));
    }

    #[test]
    fn link_changes_only_switchable_processes_and_keeps_layout() {
        let mut p = plan(
            json!([{"name":"client","enabled":true,"target":"linked","processRegex":["client$"],"ispProcessRegex":["helper$"]}]),
        );
        let before = render(&p).unwrap();
        assert!(!before.to_string().contains("helper$"));
        assert!(!p.switch_enabled());
        p.routing.as_mut().unwrap().linked = Link::Isp;
        let after = render(&p).unwrap();
        assert!(after.to_string().contains("helper$"));
        assert_eq!(before["route"]["rules"], after["route"]["rules"]);
        assert_eq!(before["dns"], after["dns"]);
        assert_eq!(before["outbounds"][0]["default"], "proxy");
        assert_eq!(after["outbounds"][0]["default"], "isp");
    }

    #[test]
    fn tun_order_keeps_protection_before_rules_and_sites_after_sniff() {
        let mut p = plan(json!([
            {"name":"participant","enabled":true,"target":"rules","processRegex":["viewer$"]},
            {"name":"site","enabled":true,"stage":"both","domain":["one.invalid"],"target":"normal"}
        ]));
        p.tun = true;
        let cfg = render(&p).unwrap();
        let r = &cfg["route"]["rules"];
        assert_eq!(r[0]["action"], "hijack-dns");
        assert_eq!(r[1]["method"], "drop");
        assert_eq!(r[2]["outbound"], "proxy");
        assert_eq!(r[3]["rules"][1]["process_path_regex"], json!(["viewer$"]));
        assert_eq!(r[4]["action"], "sniff");
        assert_eq!(r[5], r[2]);
    }

    #[test]
    fn office_requires_owned_prefix_and_fails_closed() {
        let p =
            plan(json!([{"name":"office","enabled":true,"target":"oc","suffix":["team.invalid"]}]));
        let mut cfg = render(&p).unwrap();
        assert_eq!(cfg["route"]["rules"][1]["action"], "resolve");
        assert_eq!(cfg["route"]["rules"][2]["action"], "reject");
        let mut vpn = system::VpnRoutes::default();
        vpn.office
            .insert("fixture".into(), vec!["10.2.0.0/16".into()]);
        office::install(&mut cfg, &p, &vpn, &[], "").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.windows(3).any(|w| w[0]["action"] == "resolve"
            && w[1]["outbound"] == "oc-0"
            && w[2]["action"] == "reject"));
    }

    #[test]
    fn invalid_or_empty_conditions_cannot_turn_into_a_default_route() {
        for r in [
            json!({}),
            json!({"processRegex":["["]}),
            json!({"inbound":["bogus"]}),
            json!({"domain":["https://bad"]}),
            json!({"cidr":["invalid"]}),
        ] {
            let mut rule = r;
            rule["enabled"] = json!(true);
            rule["name"] = json!("invalid");
            assert!(render(&plan(json!([rule]))).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "pinned core with loopback-only mock transports and synthetic rules"]
    fn local_configurable_routes() -> Result<(), String> {
        use crate::singbox::{runtime, storage};
        use std::{
            io::{Read, Write},
            net::{TcpListener, TcpStream},
            path::PathBuf,
            time::{Duration, Instant},
        };
        let root = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing root")?);
        let bind = || TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let (a, b, proxy, isp, direct) = (bind(), bind(), bind(), bind(), bind());
        let port = |s: &TcpListener| s.local_addr().unwrap().port();
        let ports = [port(&a), port(&b)];
        let matcher = format!(
            "(?i)^{}$",
            regex::escape(&std::env::current_exe().unwrap().to_string_lossy())
        );
        let p = plan(json!([
            {"name":"strict","enabled":true,"target":"isp","strict":true,"suffix":["pinned.invalid"],"dns":"exit","stage":"both"},
            {"name":"ordinary","enabled":true,"target":"isp","domain":["other.invalid"]},
            {"name":"office","enabled":true,"target":"oc","cidr":["192.0.2.0/24"]},
            {"name":"app site","enabled":true,"target":"normal","processRegex":[matcher],"network":"tcp","domain":["login.invalid"],"sniff":true,"privateDirect":true,"rejectQuic":true},
            {"name":"linked","enabled":true,"target":"linked","domain":["toggle.invalid"]},
            {"name":"default for app","enabled":true,"target":"direct","processRegex":[matcher]}
        ]));
        let mut cfg = fixture();
        cfg["inbounds"] = json!([
            {"type":"mixed","tag":"normal","listen":"127.0.0.1","listen_port":ports[0]},
            {"type":"mixed","tag":"fixed","listen":"127.0.0.1","listen_port":ports[1]}
        ]);
        let mock = |name: &str, s: &TcpListener| json!({"type":"http","tag":name,"server":"127.0.0.1","server_port":port(s)});
        cfg["outbounds"] = json!([{"tag":"proxy","type":"selector","outbounds":["line-x"]},
            mock("line-x",&proxy),mock(ISP_CHAIN,&isp),mock("direct",&direct),import::pool::isp_selector(false)]);
        let mut sets = live::Sets::default();
        install(&mut cfg, &p, &mut sets)?;
        sets.install(&mut cfg, &p)?;
        let _session = runtime::live::Session::prepare(&root, &mut cfg)?;
        let exe = storage::exe(&root);
        runtime::check(&exe, &cfg)?;
        drop((a, b));
        let mut run = runtime::start(&exe, &cfg, false, ports)?;
        for listener in [&proxy, &isp, &direct] {
            listener.set_nonblocking(true).unwrap();
        }
        let check =
            |run: &mut runtime::Running, host: &str, expected: &TcpListener, index: usize| {
                let mut client = TcpStream::connect(("127.0.0.1", ports[0])).unwrap();
                write!(
                    client,
                    "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
                )
                .unwrap();
                let until = Instant::now() + Duration::from_secs(3);
                let mut peer = loop {
                    if let Ok((s, _)) = expected.accept() {
                        break s;
                    }
                    assert!(Instant::now() < until, "route failed for {host}");
                    std::thread::sleep(Duration::from_millis(20));
                };
                peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                let body = run.connections().unwrap();
                let snapshot =
                    crate::singbox::topology::snapshot(&body, &p, &Default::default()).unwrap();
                assert!(
                    snapshot["flows"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["host"] == host && f["rule"]["index"] == index),
                    "wrong rule for {host}"
                );
            };
        check(&mut run, "login.invalid", &proxy, 3);
        check(&mut run, "download.invalid", &direct, 5);
        check(&mut run, "other.invalid", &isp, 1);
        run.select("isp", "proxy")?;
        check(&mut run, "other.invalid", &proxy, 1);
        check(&mut run, "sub.pinned.invalid", &isp, 0);
        run.select("isp", ISP_CHAIN)?;
        run.select("nd-provider", "isp")?;
        check(&mut run, "toggle.invalid", &isp, 4);
        let mut blocked = TcpStream::connect(("127.0.0.1", ports[0])).unwrap();
        blocked
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        blocked
            .write_all(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")
            .unwrap();
        let mut buf = [0; 64];
        let _ = blocked.read(&mut buf);
        for listener in [&proxy, &isp, &direct] {
            assert!(listener.accept().is_err());
        }
        run.stop()
    }
}
