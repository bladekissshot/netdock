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

pub(in super::super) fn probe_lines(
    exe: &Path,
    outbounds: Vec<Value>,
    targets: &[String],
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
        "dns":{"servers":[{"type":"local","tag":"local"}]},
        "route":{"default_domain_resolver":"local","auto_detect_interface":true,"rules":rules}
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
