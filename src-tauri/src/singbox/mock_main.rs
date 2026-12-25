//! Opt-in, account-free route validation. This executable is the actual socket
//! owner. It never reads Codex credentials and never sends an HTTP request to
//! the corporate endpoint. Only its dedicated child process can request UAC.
#![allow(dead_code, unused_imports)]

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}

#[cfg(windows)]
#[path = "../bindings.rs"]
mod bindings;
#[cfg(windows)]
#[path = "../network.rs"]
mod network;
#[cfg(windows)]
mod model;
#[cfg(windows)]
use model::*;
#[cfg(windows)]
mod import;
#[cfg(windows)]
mod runtime;
#[cfg(windows)]
mod storage;
#[cfg(windows)]
mod system;

// The isolated route lab never changes host IPv6 settings.
#[cfg(windows)]
mod ipv6 {
    pub fn on_tun_ready() {}
}

#[cfg(windows)]
fn valid_tun(inlet: &serde_json::Value) -> bool {
    inlet == &lab::adapter()
}

#[cfg(windows)]
fn main() -> Result<(), String> {
    runtime::worker();
    lab::run()
}

#[cfg(windows)]
mod lab {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        io::{Read, Write},
        net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::Command,
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
        System::Threading::CREATE_NO_WINDOW,
    };

    const TRACE: &str = "www.cloudflare.com";
    const TEST4: &str = "192.0.2.5";
    const TEST6: &str = "2001:db8:4e44::5";
    const WAIT: Duration = Duration::from_secs(7);
    const MOCK: &str = "netdock-mock.exe";

    // Only the two directly connected documentation prefixes are installed.
    // No change to default routes, Windows system proxy or DNS server selection.
    pub fn adapter() -> Value {
        json!({"type":"tun","interface_name":"NetDock-TUN","tag":"app-tun",
       "address":["192.0.2.1/29","2001:db8:4e44::1/125"],"stack":"mixed",
       "auto_route":false,"strict_route":false})
    }

    fn nic(ip: IpAddr) -> Option<MIB_IF_ROW2> {
        let mut dest = SOCKADDR_INET::default();
        unsafe {
            match ip {
                IpAddr::V4(v) => {
                    dest.Ipv4.sin_family = AF_INET;
                    dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
                }
                IpAddr::V6(v) => {
                    dest.Ipv6.sin6_family = AF_INET6;
                    dest.Ipv6.sin6_addr.u.Byte = v.octets();
                }
            }
            let mut row = MIB_IF_ROW2::default();
            if GetBestInterfaceEx((&raw const dest).cast(), &mut row.InterfaceIndex) != 0
                || GetIfEntry2(&mut row) != 0
                || row.OperStatus != IfOperStatusUp
            {
                return None;
            }
            Some(row)
        }
    }
    fn via_test(ip: IpAddr) -> bool {
        nic(ip).is_some_and(|row| {
            String::from_utf16_lossy(&row.Alias).trim_end_matches('\0') == "NetDock-TUN"
        })
    }
    fn via_vpn(ip: IpAddr) -> bool {
        nic(ip).is_some_and(|row| {
            let desc = String::from_utf16_lossy(&row.Description).to_ascii_lowercase();
            !via_test(ip)
                && ["wintun", "tap-windows", "openconnect"]
                    .iter()
                    .any(|name| desc.contains(name))
        })
    }
    fn tcp(addr: SocketAddr) -> Result<TcpStream, &'static str> {
        let s = TcpStream::connect_timeout(&addr, WAIT).map_err(|_| "TCP failed")?;
        s.set_read_timeout(Some(WAIT))
            .map_err(|_| "timeout settings")?;
        s.set_write_timeout(Some(WAIT))
            .map_err(|_| "timeout settings")?;
        Ok(s)
    }
    fn tls(
        host: &str,
        stream: TcpStream,
    ) -> Result<native_tls::TlsStream<TcpStream>, &'static str> {
        native_tls::TlsConnector::new()
            .map_err(|_| "TLS unavailable")?
            .connect(host, stream)
            .map_err(|_| "TLS handshake failed")
    }

    fn company(root: &Path) -> Result<(), String> {
        let data: Value = storage::read(&root.join("intranet.local.json"))?;
        let host = data["https"]
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 253
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
            .ok_or("invalid configured target")?;
        // Same TCP target as the existing OC health check, no API key or HTTP payload.
        let addresses: Vec<_> = (host, 443)
            .to_socket_addrs()
            .map_err(|_| "system DNS failed")?
            .collect();
        let candidates: Vec<_> = addresses.iter().filter(|a| via_vpn(a.ip())).collect();
        println!(
            "company: resolved={} via_vpn_adapter={}",
            addresses.len(),
            candidates.len()
        );
        if candidates.is_empty() {
            return Err("no verified VPN adapter route; no connection attempted".into());
        }
        for addr in candidates {
            let Ok(stream) = tcp(*addr) else { continue };
            if !via_vpn(addr.ip()) {
                continue;
            }
            let valid = tls(host, stream).is_ok();
            println!("company: TCP/443 connected through VPN route; tls_valid={valid}");
            if valid {
                return Ok(());
            }
        }
        Err("company: no VPN candidate passed TCP and TLS validation".into())
    }

    struct Evidence {
        ip: IpAddr,
        japan: bool,
    }
    fn parse_trace(body: &str) -> Result<Evidence, &'static str> {
        let ip = body
            .lines()
            .find_map(|s| s.strip_prefix("ip=")?.trim().parse::<IpAddr>().ok())
            .ok_or("trace IP unavailable")?;
        if !body.lines().any(|s| s.starts_with("loc=")) {
            return Err("trace country unavailable");
        }
        Ok(Evidence {
            ip,
            japan: body.lines().any(|s| s.trim() == "loc=JP"),
        })
    }
    #[derive(Copy, Clone)]
    enum Route {
        Mixed(u16),
        Tun(IpAddr),
        Direct,
    }
    fn trace(route: Route) -> Result<Evidence, &'static str> {
        let stream = match route {
            Route::Mixed(port) => {
                let mut s = tcp((Ipv4Addr::LOCALHOST, port).into())?;
                write!(
                    s,
                    "CONNECT {TRACE}:443 HTTP/1.1\r\nHost: {TRACE}:443\r\n\r\n"
                )
                .map_err(|_| "CONNECT failed")?;
                let mut response = Vec::new();
                while !response.ends_with(b"\r\n\r\n") && response.len() < 8192 {
                    let mut byte = [0u8];
                    s.read_exact(&mut byte).map_err(|_| "proxy unavailable")?;
                    response.push(byte[0]);
                }
                if !response.starts_with(b"HTTP/1.1 200") && !response.starts_with(b"HTTP/1.0 200")
                {
                    return Err("proxy rejected CONNECT");
                }
                s
            }
            Route::Tun(ip) => {
                if !via_test(ip) {
                    return Err("test destination not routed via NetDock-TUN");
                }
                let s = tcp((ip, 443).into())?;
                if !via_test(ip) {
                    return Err("route changed while connecting");
                }
                s
            }
            Route::Direct => {
                let addr = (TRACE, 443)
                    .to_socket_addrs()
                    .map_err(|_| "DNS failed")?
                    .find(|a| a.is_ipv4())
                    .ok_or("no IPv4")?;
                tcp(addr)?
            }
        };
        let mut s = tls(TRACE, stream)?;
        write!(s,"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {TRACE}\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: NetDock-Route-Check/1\r\n\r\n").map_err(|_|"GET failed")?;
        let mut body = Vec::new();
        let mut buf = [0; 2048];
        while body.len() < 16384 {
            let n = s.read(&mut buf).map_err(|_| "read failed")?;
            if n == 0 {
                break;
            }
            body.extend(&buf[..n]);
            let response = std::str::from_utf8(&body).map_err(|_| "bad response")?;
            if let Some((header, text)) = response.split_once("\r\n\r\n") {
                if !header.starts_with("HTTP/1.1 200") && !header.starts_with("HTTP/1.0 200") {
                    return Err("trace HTTP status not 200");
                }
                if text.contains("\nloc=") && text.ends_with('\n') {
                    if let Ok(ev) = parse_trace(text) {
                        return Ok(ev);
                    }
                }
            }
        }
        Err("no trace evidence")
    }
    fn report(label: &str, route: Route, expected: IpAddr) -> bool {
        match trace(route) {
            Ok(e) => {
                println!("{label}: ip_match={} loc_JP={}", e.ip == expected, e.japan);
                e.ip == expected && e.japan
            }
            Err(reason) => {
                println!("{label}: {reason}");
                false
            }
        }
    }
    fn ports() -> Result<[u16; 2], String> {
        let bind = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "bind failed");
        let a = bind()?;
        let b = bind()?;
        let port = |l: &TcpListener| {
            l.local_addr()
                .map(|a| a.port())
                .map_err(|_| "port unavailable")
        };
        Ok([port(&a)?, port(&b)?])
    }
    fn confirm_isp(cfg: &Value) -> Result<IpAddr, String> {
        let socks: Vec<_> = cfg["outbounds"]
            .as_array()
            .ok_or("no outbounds")?
            .iter()
            .filter(|o| o["type"] == "socks")
            .collect();
        let expected = socks
            .first()
            .and_then(|o| o["server"].as_str()?.parse::<IpAddr>().ok())
            .ok_or("no fixed IP in ISP profile")?;
        if socks.iter().any(|o| {
            o["server"].as_str().and_then(|s| s.parse().ok()) != Some(expected)
                || o["detour"].as_str().is_none()
        }) {
            return Err("ambiguous ISP".into());
        }
        println!(
            "ISP chains={}  expected=local landing IP, never printed",
            socks.len()
        );
        Ok(expected)
    }

    fn config(root: &Path, ports: [u16; 2], tun: bool) -> Result<Value, String> {
        let (profile, mut plan) = storage::load(root)?;
        plan.port = ports[0];
        plan.isp_port = ports[1];
        plan.tun = tun;
        plan.route_mode = "rule".into();
        plan.apps = vec![AppRule {
            enabled: true,
            path: MOCK.into(),
            target: "isp".into(),
        }];
        let mut cfg = import::compile(&profile, &plan)?;
        if tun {
            cfg["route"]["auto_detect_interface"] = json!(true);
            cfg["inbounds"]
                .as_array_mut()
                .ok_or("invalid inbounds")?
                .push(adapter());
            // A non-final address translation only. No outbound is selected here:
            // production process matching still has to choose the ISP.
            cfg["route"]["rules"].as_array_mut().ok_or("invalid rules")?.insert(0,
            json!({"inbound":["app-tun"],"ip_cidr":[format!("{TEST4}/32"),format!("{TEST6}/128")],
                "port":[443],"action":"route-options","override_address":TRACE}));
        }
        Ok(cfg)
    }

    fn control(ip: IpAddr, expected: IpAddr) -> bool {
        if !via_test(ip) {
            return false;
        }
        let Some(win) = std::env::var_os("SystemRoot") else {
            return false;
        };
        let out = Command::new(PathBuf::from(win).join("System32/curl.exe"))
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-q",
                "--silent",
                "--fail",
                "--noproxy",
                "*",
                "--max-time",
                "8",
                "--max-filesize",
                "8192",
                "--resolve",
                &format!("{TRACE}:443:{ip}"),
                "https://www.cloudflare.com/cdn-cgi/trace",
            ])
            .output();
        let ev = out
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_trace(std::str::from_utf8(&o.stdout).ok()?).ok());
        println!(
            "unselected control via TUN: {}",
            match &ev {
                Some(e) if e.ip == expected => "same ISP (unexpected)",
                Some(_) => "different exit",
                None => "no evidence",
            }
        );
        ev.is_some_and(|e| e.ip != expected)
    }

    fn check_lab(root: &Path, mode: &str) -> Result<(), String> {
        let tun = matches!(mode, "tun" | "check" | "roundtrip");
        let ports = ports()?;
        let exe = storage::exe(root);
        let mut cfg = config(root, ports, tun)?;
        let expected = confirm_isp(&cfg)?;
        if mode == "failure" {
            // Keep ownership of a loopback port, accepting and immediately
            // closing connections. No subscription secret goes to this stub.
            let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|_| "fault stub unavailable")?;
            let port = dead.local_addr().map_err(|_| "no fault stub port")?.port();
            thread::spawn(move || {
                while let Ok((stream, _)) = dead.accept() {
                    drop(stream)
                }
            });
            for node in cfg["outbounds"].as_array_mut().ok_or("missing outbounds")? {
                if node["tag"].as_str().is_some_and(|s| s.starts_with("hop-")) {
                    *node = json!({"type":"socks","tag":node["tag"],"server":"127.0.0.1","server_port":port,"version":"5"});
                }
            }
        }
        runtime::check(&exe, &cfg)?;
        println!("{mode}: core check OK");
        if mode == "check" {
            return Ok(());
        }
        let v4 = TEST4.parse::<IpAddr>().unwrap();
        let v6 = TEST6.parse::<IpAddr>().unwrap();
        if tun && (via_test(v4) || via_test(v6)) {
            return Err("existing adapter; abort".into());
        }
        let directory = root.parent().ok_or("missing profile directory")?;
        if mode == "roundtrip" {
            println!("before TUN");
            company(directory)?;
        }
        let mut running = runtime::start(&exe, &cfg, tun, ports)?;
        let mut verified = true;
        if mode == "failure" {
            for (index, port) in ports.into_iter().enumerate() {
                match trace(Route::Mixed(port)) {
                    Ok(e) => {
                        println!(
                            "dead chain entry {index}: escaped, isp={}",
                            e.ip == expected
                        );
                        verified = false
                    }
                    Err(err) => println!("dead chain entry {index}: no HTTPS response ({err})"),
                }
            }
            let alive = system::egress(ports[0]).is_some();
            println!("ordinary control during ISP failure: reachable={alive}");
            verified &= alive;
        } else {
            thread::sleep(Duration::from_secs(3));
            let mut ready = report("dedicated ISP", Route::Mixed(ports[1]), expected);
            if !ready {
                thread::sleep(Duration::from_secs(2));
                ready = report("dedicated ISP retry", Route::Mixed(ports[1]), expected);
            }
            verified &= ready;
            if tun {
                for ip in [v4, v6] {
                    let name = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
                    println!("TUN {name} route present={}", via_test(ip));
                    for _ in 0..2 {
                        verified &= report(&format!("raw TUN {name}"), Route::Tun(ip), expected);
                    }
                }
                verified &= control(v4, expected);
                if mode == "roundtrip" {
                    println!("during TUN");
                    if let Err(msg) = company(directory) {
                        println!("{msg}");
                        verified = false;
                    }
                }
            } else {
                for _ in 0..3 {
                    verified &= report("mock via normal entry", Route::Mixed(ports[0]), expected);
                }
                let control = system::egress(ports[0]);
                println!(
                    "unselected normal entry control: different_exit={}",
                    control.is_some_and(|ip| ip != expected)
                );
                verified &= control.is_some_and(|ip| ip != expected);
            }
        }
        running.stop()?;
        let deadline = Instant::now() + Duration::from_secs(6);
        while tun && (via_test(v4) || via_test(v6)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
        }
        if running.alive() || (tun && (via_test(v4) || via_test(v6))) {
            return Err("lab cleanup not confirmed".into());
        }
        let closed = ports
            .iter()
            .all(|&p| tcp((Ipv4Addr::LOCALHOST, p).into()).is_err());
        println!("worker stopped; both explicit proxy ports closed={closed}");
        verified &= closed;
        if mode == "roundtrip" {
            println!("after TUN");
            company(directory)?;
        }
        let mut outside_isp = false;
        if mode == "failure" || tun {
            // A normal application that falls back to a direct socket must not
            // be confused with an application that requires a working proxy.
            match trace(Route::Direct) {
                Ok(e) => {
                    println!(
                        "after stop: raw HTTPS allowed, ip_match={}, loc_JP={}",
                        e.ip == expected,
                        e.japan
                    );
                    outside_isp = e.ip != expected || !e.japan;
                    if outside_isp {
                        println!(
                            "FAIL: an unprotected direct socket reached a different public exit"
                        );
                    }
                }
                Err(err) => println!("after stop: direct fallback inconclusive ({err})"),
            }
            println!("Strict subscription readiness: NOT VERIFIED");
        }
        if !verified {
            return Err("route verification incomplete or mismatched".into());
        }
        if outside_isp {
            return Err("UNSAFE: proxy stopped and direct HTTPS escaped the required ISP".into());
        }
        Ok(())
    }
    pub fn run() -> Result<(), String> {
        let root =
            PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA unavailable")?)
                .join("app.netdock.desktop");
        if tauri::is_dev() {
            return Err("build with --features tauri/custom-protocol".into());
        }
        let mode = std::env::args().nth(1).unwrap_or_default();
        match mode.as_str() {
            "company" => company(&root),
            "mixed" | "tun" | "failure" | "check" | "roundtrip" => {
                check_lab(&root.join("singbox"), &mode)
            }
            _ => Err(
                "usage: netdock-mock company | check | mixed | failure | tun | roundtrip".into(),
            ),
        }
    }
}
