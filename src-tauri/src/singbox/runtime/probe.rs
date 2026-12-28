//! One non-elevated core per batch. Each platform owns its child until
//! the last sample finishes, including early returns during startup.
use super::{owns_listeners, spawn_probe, CORE_EXIT, FAILED, TICK};
use serde_json::{json, Value};
use std::{
    net::TcpListener,
    path::Path,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub(in super::super) struct ProbeDns {
    servers: Vec<Value>,
    resolver: Value,
}

impl ProbeDns {
    // Nodes can rely on a direct DoH resolver and its bootstrap server. Keep
    // only that chain: a probe has no managed proxy selector or DNS rules.
    pub(in super::super) fn from_template(template: &Value) -> Self {
        let resolver = &template["route"]["default_domain_resolver"];
        let servers = template["dns"]["servers"].as_array().into_iter().flatten();
        let mut chain = Vec::new();
        let mut current = resolver;
        while !current.is_null() {
            let Some(tag) = current.as_str().or_else(|| current["server"].as_str()) else {
                return Self::default();
            };
            let Some(server) = servers.clone().find(|s| s["tag"] == tag) else {
                return Self::default();
            };
            if server.get("detour").is_some() || chain.contains(server) {
                return Self::default();
            }
            chain.push(server.clone());
            current = &server["domain_resolver"];
        }
        if chain.is_empty() {
            return Self::default();
        }
        chain.reverse();
        Self {
            servers: chain,
            resolver: resolver.clone(),
        }
    }
}

impl Default for ProbeDns {
    fn default() -> Self {
        Self {
            servers: vec![json!({"type":"local","tag":"local"})],
            resolver: json!("local"),
        }
    }
}

pub(in super::super) fn probe_lines(
    exe: &Path,
    outbounds: Vec<Value>,
    targets: &[String],
    dns: ProbeDns,
    sample: fn(u16) -> Option<u64>,
) -> Result<Vec<Option<u64>>, String> {
    static BATCH: Mutex<()> = Mutex::new(());
    let _guard = BATCH
        .try_lock()
        .map_err(|_| "上一次线路测试尚未结束，请稍后重试")?;
    let mut reserved = Vec::new();
    let mut ports = Vec::new();
    let mut inbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, target) in targets.iter().enumerate() {
        let socket = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| FAILED)?;
        let port = socket.local_addr().map_err(|_| FAILED)?.port();
        reserved.push(socket);
        ports.push(port);
        let tag = format!("sample-{i}");
        inbounds.push(json!({"type":"mixed","tag":tag,"listen":"127.0.0.1","listen_port":port}));
        rules.push(json!({"inbound":[tag],"outbound":target}));
    }
    let cfg = json!({
        "log":{"disabled":true},"inbounds":inbounds,"outbounds":outbounds,
        "dns":{"servers":dns.servers},
        "route":{"default_domain_resolver":dns.resolver,"auto_detect_interface":true,"rules":rules}
    });
    drop(reserved);
    let mut core = spawn_probe(exe, &cfg)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !owns_listeners(core.child.id(), &ports, false) {
        if core.child.try_wait().map_err(|_| FAILED)?.is_some() {
            return Err(CORE_EXIT.into());
        }
        if Instant::now() >= deadline {
            return Err("测试端口启动超时，请重试".into());
        }
        thread::sleep(TICK);
    }
    let results = thread::scope(|scope| {
        let tasks: Vec<_> = ports
            .into_iter()
            .map(|port| scope.spawn(move || sample(port)))
            .collect();
        tasks
            .into_iter()
            .map(|t| t.join().unwrap_or(None))
            .collect()
    });
    Ok(results)
}

#[cfg(test)]
pub(in super::super) fn test_dns_core(exe: &Path, config: &Value) -> Result<impl Sized, String> {
    assert!(config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["listen"] == "127.0.0.1"
            && i["type"] == "direct"
            && i.get("override_address").is_none()));
    spawn_probe(exe, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_use_the_profile_resolver_and_only_its_direct_dependencies() {
        let mut template = json!({
            "route":{"default_domain_resolver":{"server":"direct","strategy":"prefer_ipv4"}},
            "dns":{"servers":[
                {"tag":"remote","type":"https","detour":"proxy"},
                {"tag":"direct","type":"https","domain_resolver":"bootstrap"},
                {"tag":"bootstrap","type":"udp"}
            ]}
        });
        let dns = ProbeDns::from_template(&template);
        assert_eq!(dns.resolver, template["route"]["default_domain_resolver"]);
        assert_eq!(dns.servers.len(), 2);
        assert_eq!(dns.servers[0]["tag"], "bootstrap");
        assert_eq!(dns.servers[1]["tag"], "direct");
        template["route"]["default_domain_resolver"] = json!("direct");
        assert_eq!(ProbeDns::from_template(&template).resolver, "direct");
        for invalid in ["remote", "direct", "missing"] {
            template["dns"]["servers"][1]["domain_resolver"] = json!(invalid);
            assert_eq!(ProbeDns::from_template(&template).resolver, "local");
        }
    }
}
