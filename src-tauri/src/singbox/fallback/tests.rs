use super::*;
#[cfg(windows)]
use crate::singbox::{manage, storage};
use simple_dns::{Name, Packet, PacketFlag, Question, CLASS, RCODE, TYPE};
#[cfg(windows)]
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn migration_and_tun_filter_availability() {
    let mut old = json!(Plan::default());
    old.as_object_mut().unwrap().remove("ipv6Mode");
    let mut plan: Plan = serde_json::from_value(old).unwrap();
    assert!(plan.ipv6_mode == Ipv6Mode::Auto);
    assert!(!enabled(&plan));
    plan.tun = true;
    assert!(enabled(&plan));
    plan.ipv6_mode = Ipv6Mode::Native;
    assert!(enabled(&plan));
    plan.ipv6_mode = Ipv6Mode::Ipv4;
    assert!(enabled(&plan));
}

#[test]
fn ipv6_mode_switch_preserves_the_resolver_and_skips_native_probes() {
    let plan = Plan {
        tun: true,
        ipv6_mode: Ipv6Mode::Native,
        ..Default::default()
    };
    let mut cfg = json!({"inbounds":[],"route":{"rules":[],"rule_set":[{"tag":"nd-live-aaaa"}]},
        "dns":{"servers":[],"rules":[{"inbound":["app-tun"],"server":"original"}]}});
    let mut session = Session::prepare(&mut cfg, &plan).unwrap().unwrap();
    assert_eq!(cfg["dns"]["rules"][1]["rule_set"], json!(["nd-live-aaaa"]));
    session.start();
    assert!(session.view().is_null());
    session.change(Ipv6Mode::Ipv4);
    for _ in 0..100 {
        if session.view()["status"] == "forced" {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(session.view()["fallback"], true);
    session.change(Ipv6Mode::Native);
    assert!(session.view().is_null());
}

#[test]
fn dns_priority_and_no_recursion() {
    let mut cfg = json!({"inbounds":[],"route":{"rules":[{"action":"hijack-dns"}]},
        "dns":{"servers":[],"rules":[{"server":"oc-local"},{"server":"codex-isp-dns"},
        {"inbound":["app-tun"],"server":"original"},{"server":"remote"}]}});
    install(&mut cfg, 51515, 51516).unwrap();
    let rules = &cfg["dns"]["rules"];
    assert_eq!(
        rules[0],
        json!({"inbound":["nd-dns-return"],"server":"original"})
    );
    assert_eq!(rules[1]["server"], "oc-local");
    assert_eq!(rules[2]["server"], "codex-isp-dns");
    assert_eq!(rules[3]["query_type"], json!(["AAAA"]));
    assert_eq!(rules[3]["disable_cache"], true);
    assert_eq!(rules[3]["inbound"], json!(["app-tun"]));
    assert_eq!(rules[4]["server"], "original");
    assert_eq!(rules[5]["server"], "remote");
}

fn query(port: u16, host: &str, kind: TYPE) -> Vec<std::net::IpAddr> {
    let data = query_raw(port, host, kind);
    dns::addresses(&Packet::parse(&data).unwrap(), kind, &[])
}

fn query_raw(port: u16, host: &str, kind: TYPE) -> Vec<u8> {
    let sock = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    let mut query = Packet::new_query(17324);
    query.set_flags(PacketFlag::RECURSION_DESIRED);
    query.questions.push(Question::new(
        Name::new(host).unwrap(),
        kind.into(),
        CLASS::IN.into(),
        false,
    ));
    sock.send_to(&query.build_bytes_vec().unwrap(), (LOOPBACK, port))
        .unwrap();
    let mut data = [0; 4096];
    let len = sock.recv(&mut data).unwrap();
    let reply = Packet::parse(&data[..len]).unwrap();
    assert_eq!(reply.id(), query.id());
    assert_eq!(reply.rcode(), RCODE::NoError);
    data[..len].to_vec()
}

#[test]
#[cfg(windows)]
#[ignore = "real DNS through isolated loopback listeners with the installed core; no TUN or proxy changes"]
fn local_auto_fallback() -> Result<(), String> {
    let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
    let (source, mut plan) = storage::load(&dir)?;
    plan.tun = true;
    plan.ipv6_mode = Ipv6Mode::Auto;
    let mut cfg = manage::compile(&source, &plan)?;
    let exe = storage::exe(&dir);
    check(&exe, &cfg, &plan).map_err(|e| format!("compiled: {e}"))?;
    let mut service = Session::prepare(&mut cfg, &plan)?.unwrap();
    runtime::check(&exe, &cfg).map_err(|e| format!("prepared: {e}"))?;
    let inbound = cfg["inbounds"].as_array().unwrap().last().unwrap().clone();
    let port = UdpSocket::bind((LOOPBACK, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cfg["inbounds"] = json!([inbound,{"type":"direct","listen":"127.0.0.1","network":"udp","tag":"app-tun","listen_port":port}]);
    cfg["route"] = json!({"auto_detect_interface":true,"rules":[{"inbound":["nd-dns-return","app-tun"],"action":"hijack-dns"}]});
    cfg["outbounds"] = json!([{"type":"direct","tag":"direct"}]);
    // Keep only direct resolution. No subscriber, VPN or ISP credentials in the test process.
    cfg["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .retain(|s| s.get("detour").is_none() && s["type"] != "local");
    cfg["dns"]["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["inbound"] == json!(["app-tun"]) || r["inbound"] == json!(["nd-dns-return"]));
    // This fixture drops the routing table, including its live mode gate.
    for rule in cfg["dns"]["rules"].as_array_mut().unwrap() {
        rule.as_object_mut().unwrap().remove("rule_set");
    }
    cfg["dns"]["final"] = cfg["dns"]["rules"][0]["server"].clone();
    cfg["route"]["default_domain_resolver"] = json!({"server":cfg["dns"]["final"]});
    eprintln!("isolated rules: {}", cfg["dns"]["rules"]);
    runtime::check(&exe, &cfg).map_err(|e| format!("isolated: {e}"))?;
    let _core = runtime::test_dns_core(&exe, &cfg)?;
    thread::sleep(Duration::from_secs(2));
    let hosts = ["lol.qq.com", "www.baidu.com", "www.qq.com"];
    for host in hosts {
        assert!(
            !query(port, host, TYPE::AAAA).is_empty(),
            "no baseline AAAA for {host}"
        );
        assert!(!query(port, host, TYPE::A).is_empty());
    }
    service.start();
    let mut prev = Value::Null;
    for _ in 0..70 {
        thread::sleep(Duration::from_millis(500));
        let now = service.view();
        if prev != now {
            eprintln!("{now}");
            prev = now;
        }
        if matches!(
            prev["status"].as_str(),
            Some("healthy" | "unknown" | "degraded")
        ) {
            break;
        }
    }
    assert!(prev["at"].as_u64().unwrap() > 0);
    let degraded = prev["fallback"].as_bool().unwrap();
    for host in hosts {
        assert_eq!(query(port, host, TYPE::AAAA).is_empty(), degraded);
        assert!(!query(port, host, TYPE::A).is_empty());
    }
    // Exercise both directions, including cache invalidation, even on a healthy network.
    for fallback in [true, false] {
        service.state.lock().unwrap().fallback = fallback;
        for host in hosts {
            assert_eq!(query(port, host, TYPE::AAAA).is_empty(), fallback);
            assert!(!query(port, host, TYPE::A).is_empty());
        }
    }
    Ok(())
}

#[test]
fn only_dual_stack_public_answers_are_filtered() {
    use simple_dns::{rdata::RData, ResourceRecord};
    use std::net::{IpAddr, Ipv6Addr};
    let exclusions = [
        "142.250.0.0/16".parse().unwrap(),
        "2408:1234::/32".parse().unwrap(),
    ];
    for addr in [
        "fc00::1",
        "::1",
        "fe80::123",
        "10.0.0.4",
        "192.168.12.12",
        "169.254.1.2",
        "100.64.0.1",
        "142.250.1.2",
        "2408:1234:1::1",
    ] {
        assert!(!dns::public(addr.parse().unwrap(), &exclusions), "{addr}");
    }
    assert!(dns::public("223.5.5.5".parse().unwrap(), &exclusions));
    let mut r = Packet::new_reply(45);
    let record = |addr: Ipv6Addr| {
        ResourceRecord::new(
            Name::new("example.org").unwrap(),
            CLASS::IN,
            60,
            RData::AAAA(addr.into()),
        )
    };
    r.answers.push(record("2400:3200::1".parse().unwrap()));
    assert_eq!(
        dns::addresses(&r, TYPE::AAAA, &exclusions),
        vec!["2400:3200::1".parse::<IpAddr>().unwrap()]
    );
    assert!(dns::addresses(&r, TYPE::A, &exclusions).is_empty());
    r.answers.push(record("fdfe::1".parse().unwrap()));
    assert!(dns::addresses(&r, TYPE::AAAA, &exclusions).is_empty());
}

#[test]
fn loopback_filter_preserves_v6_only_private_and_excluded_networks() {
    use simple_dns::{rdata::RData, ResourceRecord, QTYPE};
    let mut cfg = json!({"inbounds":[{"tag":"app-tun","route_exclude_address":["2408:1234::/32"]}],
        "route":{"rules":[]},"dns":{"servers":[],"rules":[{"inbound":["app-tun"],"server":"local"}]}});
    let plan = Plan {
        tun: true,
        ipv6_mode: Ipv6Mode::Ipv4,
        ..Default::default()
    };
    let service = Session::prepare(&mut cfg, &plan).unwrap().unwrap();
    let port = cfg["dns"]["servers"][0]["server_port"].as_u64().unwrap() as u16;
    let upstream = cfg["inbounds"][1]["listen_port"].as_u64().unwrap() as u16;
    let sock = UdpSocket::bind((LOOPBACK, upstream)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 2048];
        for _ in 0..8 {
            let (n, peer) = sock.recv_from(&mut buf).unwrap();
            let mut p = Packet::parse(&buf[..n]).unwrap().into_reply();
            let q = &p.questions[0];
            let host = q.qname.to_string();
            let rr = if q.qtype == QTYPE::TYPE(TYPE::AAAA) {
                let addr = match host.as_str() {
                    "private.test" => "fd00::5",
                    "office.test" => "2408:1234::42",
                    _ => "2400:3200::1",
                };
                Some(RData::AAAA(
                    addr.parse::<std::net::Ipv6Addr>().unwrap().into(),
                ))
            } else {
                match host.as_str() {
                    "only.test" => None,
                    "local.test" => Some(RData::A(Ipv4Addr::new(10, 0, 0, 2).into())),
                    _ => Some(RData::A(Ipv4Addr::new(223, 5, 5, 5).into())),
                }
            };
            if let Some(data) = rr {
                p.answers
                    .push(ResourceRecord::new(q.qname.clone(), CLASS::IN, 45, data));
            }
            sock.send_to(&p.build_bytes_vec().unwrap(), peer).unwrap();
        }
    });
    assert!(query(port, "dual.test", TYPE::AAAA).is_empty());
    for name in ["only.test", "local.test", "office.test"] {
        assert_eq!(query(port, name, TYPE::AAAA).len(), 1, "{name}");
    }
    // The private address is intentionally excluded by the public-address helper.
    let private = query_raw(port, "private.test", TYPE::AAAA);
    assert_eq!(Packet::parse(&private).unwrap().answers.len(), 1);
    worker.join().unwrap();
    drop(service);
    for _ in 0..50 {
        if UdpSocket::bind((LOOPBACK, port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("filter did not release its listener");
}
