//! A session-scoped DNS filter. Only the ordinary TUN resolver's AAAA
//! questions pass through it. sing-box still owns the upstream DoH, cache,
//! office/ISP exceptions and the complete packet routing policy.
use super::{runtime, Ipv6Mode, Plan};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, UdpSocket},
    sync::{Arc, Mutex},
    thread,
};
use tokio::sync::{oneshot, watch};

mod dns;
mod health;
#[cfg(test)]
mod tests;

const FAILED: &str = "无法启动 IPv6 自动降级服务，请检查本地端口或选择原生双栈";
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

pub(super) struct Session {
    state: Arc<Mutex<health::Health>>,
    ready: Option<oneshot::Sender<()>>,
    mode: watch::Sender<Ipv6Mode>,
    _stop: oneshot::Sender<()>,
}

fn enabled(plan: &Plan) -> bool {
    plan.tun
}

fn install(cfg: &mut Value, port: u16, upstream: u16) -> Result<(), String> {
    let gate = super::import::live::AAAA;
    let live = cfg["route"]["rule_set"]
        .as_array()
        .is_some_and(|a| a.iter().any(|s| s["tag"] == gate));
    let dns = &mut cfg["dns"];
    let rules = dns["rules"].as_array_mut().ok_or(FAILED)?;
    let at = rules
        .iter()
        .position(|r| {
            r["inbound"] == json!(["app-tun"])
                && r["server"].is_string()
                && r.get("rule_set").is_none()
        })
        .ok_or(FAILED)?;
    let direct = rules[at]["server"].clone();
    // A distinct inbound prevents recursion. Keep OC, account sites and
    // explicitly pinned DNS policies ahead of the shared TUN catch-all.
    rules.insert(
        at,
        json!({
            "inbound":["app-tun"], "query_type":["AAAA"],
            "server":"nd-aaaa", "disable_cache":true
        }),
    );
    if live {
        rules[at]["rule_set"] = json!([gate]);
    }
    rules.insert(0, json!({"inbound":["nd-dns-return"],"server":direct}));
    dns["servers"]
        .as_array_mut()
        .ok_or(FAILED)?
        .push(json!({"type":"udp","tag":"nd-aaaa","server":"127.0.0.1","server_port":port}));
    cfg["inbounds"]
        .as_array_mut()
        .ok_or(FAILED)?
        .push(runtime::dns_return(upstream));
    cfg["route"]["rules"].as_array_mut().ok_or(FAILED)?.insert(
        0,
        json!({"inbound":["nd-dns-return"],"action":"hijack-dns"}),
    );
    Ok(())
}

pub(super) fn check(exe: &std::path::Path, cfg: &Value, plan: &Plan) -> Result<(), String> {
    if !enabled(plan) {
        return runtime::check(exe, cfg);
    }
    // check does not bind ports. Runtime allocates a fresh pair on every
    // launch, including rollback to a previously compiled configuration.
    let mut checked = cfg.clone();
    install(&mut checked, 41051, 41052)?;
    runtime::check(exe, &checked)
}

impl Session {
    pub(super) fn prepare(cfg: &mut Value, plan: &Plan) -> Result<Option<Self>, String> {
        if !enabled(plan) {
            return Ok(None);
        }
        let bind = || UdpSocket::bind((LOOPBACK, 0)).map_err(|_| FAILED);
        let listener = bind()?;
        let port = listener.local_addr().map_err(|_| FAILED)?.port();
        let upstream = bind()?.local_addr().map_err(|_| FAILED)?.port();
        listener.set_nonblocking(true).map_err(|_| FAILED)?;
        let excluded: Vec<IpNet> = cfg["inbounds"]
            .as_array()
            .ok_or(FAILED)?
            .iter()
            .filter(|i| i["tag"] == "app-tun")
            .flat_map(|i| i["route_exclude_address"].as_array().into_iter().flatten())
            .filter_map(|s| s.as_str()?.parse().ok())
            .collect();
        install(cfg, port, upstream)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| FAILED)?;
        let socket = {
            let _enter = rt.enter();
            tokio::net::UdpSocket::from_std(listener).map_err(|_| FAILED)?
        };
        let forced = plan.ipv6_mode == Ipv6Mode::Ipv4;
        let state = Arc::new(Mutex::new(health::Health::new(forced)));
        let shared = state.clone();
        let (ready, started) = oneshot::channel();
        let (mode, mut changes) = watch::channel(plan.ipv6_mode);
        let (stop, stopped) = oneshot::channel::<()>();
        thread::Builder::new()
            .name("nd-ipv6".into())
            .spawn(move || {
                rt.block_on(async move {
                    let excluded = Arc::new(excluded);
                    tokio::spawn(dns::serve(
                        socket,
                        upstream,
                        shared.clone(),
                        excluded.clone(),
                    ));
                    tokio::spawn(async move {
                        if started.await.is_err() {
                            return;
                        }
                        loop {
                            let mode = *changes.borrow_and_update();
                            *shared.lock().unwrap_or_else(|e| e.into_inner()) =
                                health::Health::new(mode == Ipv6Mode::Ipv4);
                            if mode == Ipv6Mode::Auto {
                                let task = tokio::spawn(health::monitor(
                                    shared.clone(),
                                    upstream,
                                    excluded.clone(),
                                ));
                                let closed = changes.changed().await.is_err();
                                task.abort();
                                let _ = task.await;
                                if closed {
                                    break;
                                }
                            } else if changes.changed().await.is_err() {
                                break;
                            }
                        }
                    });
                    // Dropping Active closes the sender and cancels all pending
                    // probes and lookups when this private runtime goes away.
                    let _ = stopped.await;
                });
            })
            .map_err(|_| FAILED)?;
        Ok(Some(Self {
            state,
            ready: Some(ready),
            mode,
            _stop: stop,
        }))
    }

    pub(super) fn start(&mut self) {
        if let Some(tx) = self.ready.take() {
            let _ = tx.send(());
        }
    }

    pub(super) fn change(&self, mode: Ipv6Mode) {
        if *self.mode.borrow() != mode {
            self.mode.send_replace(mode);
        }
    }

    pub(super) fn view(&self) -> Value {
        if *self.mode.borrow() == Ipv6Mode::Native {
            return Value::Null;
        }
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        json!(&*state)
    }
}
