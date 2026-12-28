use super::storage;
use crate::{bindings::check_local_file, macos::Host};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "runtime/control.rs"]
mod control;
#[path = "runtime/probe.rs"]
mod probe;
pub(super) use probe::{probe_lines, ProbeDns};
#[path = "runtime/live.rs"]
pub(super) mod live;

// Official sing-box 1.13.14 darwin-arm64 executable, before any re-signing.
const CORE: &str = "813d8effd02a19572a8d75aef29fc073101404ca535b2496be86f21827c7684d";
const CHANGED: &str = "随包 sing-box 1.13.14 或 SRS 规则库校验失败";
const INVALID: &str = "sing-box 配置无效，请检查节点、端口和规则库";
const FAILED: &str = "无法启动随包 sing-box，请检查应用安装";
const TICK: Duration = Duration::from_millis(150);

fn pinned(path: &Path, expected: &str) -> Result<(), &'static str> {
    check_local_file(path)?;
    if fs::metadata(path).map_err(|_| CHANGED)?.len() > 64 * 1024 * 1024 {
        return Err(CHANGED);
    }
    let digest = storage::checksum(&fs::read(path).map_err(|_| CHANGED)?);
    if digest != expected {
        return Err(CHANGED);
    }
    Ok(())
}

fn spawn(exe: &Path, bytes: &[u8], checking: bool) -> Result<Child, &'static str> {
    pinned(exe, CORE)?;
    let mut child = Command::new(exe)
        .args([
            if checking { "check" } else { "run" },
            "-c",
            "stdin",
            "--disable-color",
        ])
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    if child
        .stdin
        .take()
        .is_none_or(|mut pipe| pipe.write_all(bytes).is_err())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(INVALID);
    }
    Ok(child)
}

fn encode(config: &Value) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = Zeroizing::new(serde_json::to_vec(config).map_err(|_| INVALID)?);
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

pub fn check(exe: &Path, config: &Value) -> Result<(), String> {
    let mut child = spawn(exe, &encode(config)?, true)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().map_err(|_| FAILED)? {
            return if status.success() {
                Ok(())
            } else {
                Err(INVALID.into())
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("内核配置校验超时".into());
        }
        thread::sleep(TICK);
    }
}

pub(super) fn dns_return(port: u16) -> Value {
    serde_json::json!({"type":"direct","tag":"nd-dns-return","network":"udp",
        "listen":"127.0.0.1","listen_port":port})
}

// Resolve the desktop user's data directory even when the supervisor runs
// as root. The worker is single-threaded here, before starting the selector.
fn data_root(uid: libc::uid_t) -> Result<std::path::PathBuf, &'static str> {
    use std::{ffi::CStr, os::unix::ffi::OsStrExt};
    let home = unsafe {
        let user = libc::getpwuid(uid).as_ref().ok_or(INVALID)?;
        if user.pw_dir.is_null() {
            return Err(INVALID);
        }
        CStr::from_ptr(user.pw_dir).to_bytes().to_owned()
    };
    Ok(Path::new(std::ffi::OsStr::from_bytes(&home))
        .join("Library/Application Support/app.netdock.desktop/singbox"))
}

pub(crate) fn launch(
    bytes: &[u8],
    uid: u32,
    selector: UnixStream,
) -> Result<(Child, [u16; 2]), &'static str> {
    let mut config: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let inbounds = config["inbounds"].as_array().ok_or(INVALID)?;
    let tun = inbounds.len() >= 3;
    if !(2..=4).contains(&inbounds.len())
        || tun != (unsafe { libc::geteuid() } == 0)
        || config["log"] != serde_json::json!({"level":"warn"})
        || config.as_object().ok_or(INVALID)?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "log" | "inbounds" | "outbounds" | "dns" | "route"
            )
        })
    {
        return Err(INVALID);
    }
    let mut ports = [0; 2];
    for (item, port) in inbounds.iter().zip(&mut ports) {
        if item["type"] != "mixed" || item["listen"] != "127.0.0.1" {
            return Err(INVALID);
        }
        *port = u16::try_from(item["listen_port"].as_u64().ok_or(INVALID)?).map_err(|_| INVALID)?;
    }
    if ports[0] == ports[1] || ports.contains(&0) {
        return Err(INVALID);
    }
    if tun
        && (inbounds[2]["type"] != "tun"
            || inbounds[2]["auto_route"] != true
            || inbounds[2].get("interface_name").is_some())
    {
        return Err(INVALID);
    }
    if let Some(dns) = inbounds.get(3) {
        let port =
            u16::try_from(dns["listen_port"].as_u64().ok_or(INVALID)?).map_err(|_| INVALID)?;
        if port < 1024
            || dns != &dns_return(port)
            || config["route"]["rules"][0]
                != serde_json::json!({"inbound":["nd-dns-return"],"action":"hijack-dns"})
        {
            return Err(INVALID);
        }
    }
    let root = data_root(uid)?;
    for rule in config["route"]["rule_set"].as_array().into_iter().flatten() {
        if rule["format"] == "source" {
            live::validate_at(&root, rule).map_err(|_| INVALID)?;
            continue;
        }
        let path = Path::new(rule["path"].as_str().ok_or(INVALID)?);
        if rule["type"] != "local"
            || rule["format"] != "binary"
            || path.extension().is_none_or(|s| s != "srs")
        {
            return Err(INVALID);
        }
        let digest = path.file_stem().and_then(|v| v.to_str()).ok_or(INVALID)?;
        pinned(path, digest)?;
    }
    let exe = storage::bundled_core();
    if tun {
        // Authorization and stopping the previous TUN can both change the routing table.
        let mut exclude = super::system::vpn_routes(true)
            .map_err(|_| INVALID)?
            .exclude;
        // Only exact IPs can be excluded by the offline VPN handoff. Never
        // install a caller-supplied default route or broad network prefix.
        let gateways = root.join("oc-gateways.local.json");
        if gateways.try_exists().map_err(|_| INVALID)? {
            let ips: Vec<std::net::IpAddr> = storage::read(&gateways).map_err(|_| INVALID)?;
            if ips.len() > 32 {
                return Err(INVALID);
            }
            for ip in ips {
                exclude.push(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }));
            }
            exclude.sort();
            exclude.dedup();
        }
        config["inbounds"][2]["route_exclude_address"] = serde_json::json!(exclude);
    }
    let controller = control::Controller::prepare(&mut config).map_err(|_| INVALID)?;
    let mut child = spawn(&exe, &encode(&config).map_err(|_| INVALID)?, false)?;
    if let Some(mut api) = controller {
        api.attach(child.id());
        if thread::Builder::new()
            .name("nd-selector".into())
            .spawn(move || serve(selector, api))
            .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(FAILED);
        }
    }
    Ok((child, ports))
}

// The worker owns the controller and checks its child's listener, including
// elevated TUN sessions where the desktop cannot inspect root-owned sockets.
fn serve(mut stream: UnixStream, api: control::Controller) {
    let mut size = [0];
    while stream.read_exact(&mut size).is_ok() {
        let mut request = vec![0; usize::from(size[0])];
        if stream.read_exact(&mut request).is_err() {
            break;
        }
        let Ok((group, next)) = serde_json::from_slice::<(String, String)>(&request) else {
            break;
        };
        let selected = api.select(&group, &next).is_ok();
        if stream.write_all(&[u8::from(selected)]).is_err() {
            break;
        }
    }
}

const CORE_EXIT: &str = "sing-box 内核在启动完成前退出，请检查代理端口和内核配置";

struct ProbeCore {
    child: Child,
}

impl Drop for ProbeCore {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_probe(exe: &Path, config: &Value) -> Result<ProbeCore, String> {
    let child = spawn(exe, &encode(config)?, false)?;
    Ok(ProbeCore { child })
}

fn listening(pid: u32, ports: [u16; 2], managed: bool) -> bool {
    owns_listeners(pid, &ports, managed)
}

fn owns_listeners(pid: u32, ports: &[u16], _: bool) -> bool {
    let Ok(result) = Command::new("/usr/sbin/lsof")
        .args([
            "-nP",
            "-a",
            "-p",
            &pid.to_string(),
            "-iTCP",
            "-sTCP:LISTEN",
            "-Fn",
        ])
        .output()
    else {
        return false;
    };
    let lines = String::from_utf8_lossy(&result.stdout);
    result.status.success()
        && ports
            .iter()
            .all(|p| lines.lines().any(|line| line == format!("n127.0.0.1:{p}")))
}

pub(crate) fn ready(child: &mut Child, ports: [u16; 2]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        if listening(child.id(), ports, false) {
            return matches!(child.try_wait(), Ok(None));
        }
        thread::sleep(TICK);
    }
    false
}

pub struct Running(Host);
impl Running {
    pub(super) fn select(&mut self, group: &str, next: &str) -> Result<(), String> {
        const ERROR: &str = "无法确认运行中内核的节点选择，请检查托管状态";
        let request = serde_json::to_vec(&(group, next)).map_err(|_| ERROR)?;
        let size = u8::try_from(request.len()).map_err(|_| ERROR)?;
        let stream = self.0.selector.as_mut().ok_or(ERROR)?;
        let mut reply = [0];
        if stream
            .write_all(&[size])
            .and_then(|_| stream.write_all(&request))
            .and_then(|_| stream.read_exact(&mut reply))
            .is_err()
        {
            self.0.selector = None;
            return Err(ERROR.into());
        }
        if reply != [1] {
            return Err(ERROR.into());
        }
        Ok(())
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    pub fn stop(&mut self) -> Result<(), String> {
        if self.alive() {
            self.0.signal();
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.alive() {
            if Instant::now() >= deadline {
                return Err("尚未确认 sing-box 已停止".into());
            }
            thread::sleep(TICK);
        }
        Ok(())
    }
}
pub fn start(_: &Path, config: &Value, tun: bool, _: [u16; 2]) -> Result<Running, String> {
    Ok(Running(Host::start(
        &encode(config)?,
        crate::macos::Job::SingBox { tun },
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox::{fallback, manage, proxifier, system};
    use serde_json::json;

    #[test]
    #[ignore = "read local migration inputs and check with the bundled core, no listeners"]
    fn mac_import_check() -> Result<(), String> {
        let origin = system::source().ok_or("v2rayN data missing")?;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(uuid::Uuid::new_v4().to_string());
        let result = (|| {
            let (source, mut plan) = storage::migrate(&origin, &root)?;
            if source.template["splitProxy"] == true {
                proxifier::read(&origin, &mut plan)?;
            }
            system::normalize(&mut plan)?;
            assert!(!plan.system_proxy && !plan.tun && !plan.clear_proxy);
            for tun in [false, true] {
                plan.tun = tun;
                let mut config = manage::compile(&source, &plan)?;
                let core = storage::bundled_core();
                fallback::check(&core, &config, &plan)?;
                let _rules = live::Session::prepare(&root, &mut config)?;
                fallback::check(&core, &config, &plan)?;
            }
            Ok(())
        })();
        if root.exists() {
            fs::remove_dir_all(root).unwrap();
        }
        result
    }

    #[test]
    #[ignore = "read saved plan and test isolated loopback DNS and proxies, never install TUN or system settings"]
    fn mac_network_preflight() -> Result<(), String> {
        use super::super::{mac_dns, Ipv6Mode};
        use std::net::{TcpListener, UdpSocket};
        let dir = data_root(unsafe { libc::getuid() })?;
        let (source, mut plan) = storage::load(&dir)?;
        plan.tun = true;
        plan.ipv6_mode = Ipv6Mode::Auto;
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (a, b, d) = (bind(), bind(), bind());
        plan.port = a.local_addr().unwrap().port();
        plan.isp_port = b.local_addr().unwrap().port();
        let addr = d.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).unwrap();
        let mut cfg = manage::compile(&source, &plan)?;
        let (id, name) = system::service_name(None)?;
        assert_eq!(system::service_name(Some(&id))?.1, name);
        let _ = mac_dns::servers(&name)?;
        let core = storage::bundled_core();
        fallback::check(&core, &cfg, &plan)?;
        assert!(!super::super::import::pool::unsafe_tls(&cfg));
        assert!(mac_dns::can_manage(&cfg));
        assert_eq!(cfg["inbounds"][2]["address"][0], "198.18.254.1/30");
        assert!(cfg["inbounds"][2]["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| !s
                .as_str()
                .unwrap()
                .parse::<ipnet::IpNet>()
                .unwrap()
                .contains(&system::TUN_PEER.parse::<std::net::IpAddr>().unwrap())));
        let mut session = fallback::Session::prepare(&mut cfg, &plan)?.unwrap();
        check(&core, &cfg)?;
        cfg["inbounds"][2] =
            json!({"type":"direct","tag":"app-tun","listen":"127.0.0.1","listen_port":addr.port()});
        cfg["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"inbound":["app-tun"],"action":"hijack-dns"}));
        cfg["route"]
            .as_object_mut()
            .unwrap()
            .remove("auto_detect_interface");
        cfg["route"]["default_interface"] = json!("en0");
        assert!(cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["listen"] == "127.0.0.1" && i["type"] != "tun"));
        check(&core, &cfg)?;
        drop((a, b, d, udp));
        let mut worker = spawn_probe(&core, &cfg)?;
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(100));
            if mac_dns::probe(addr).is_some() {
                break;
            }
            assert!(worker.child.try_wait().unwrap().is_none(), "core exited");
        }
        assert!(mac_dns::probe(addr).is_some(), "TCP/UDP gateway probe");
        session.start();
        for _ in 0..100 {
            if session.view()["at"] != 0 {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let sample = session.view();
        eprintln!("Auto DNS sample: {sample}");
        if sample["noIpv6Route"] == true {
            assert_eq!(sample["fallback"], true);
        }
        session.change(Ipv6Mode::Ipv4);
        thread::sleep(Duration::from_millis(100));
        let intranet: Value = storage::read(&dir.parent().unwrap().join("intranet.local.json"))?;
        let company = intranet["https"]
            .as_str()
            .ok_or("missing office HTTPS probe")?;
        for (host, typ, expect) in [
            ("www.baidu.com", "A", true),
            ("www.baidu.com", "AAAA", false),
            ("chatgpt.com", "A", true),
            ("chatgpt.com", "AAAA", false),
            (company, "A", true),
        ] {
            let r = Command::new("/usr/bin/dig")
                .args([
                    "@127.0.0.1",
                    "-p",
                    &addr.port().to_string(),
                    "+short",
                    "+time=6",
                    "+tries=1",
                    host,
                    typ,
                ])
                .output()
                .unwrap();
            assert!(r.status.success());
            let answer = String::from_utf8_lossy(&r.stdout);
            let ips = answer
                .lines()
                .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
                .collect::<Vec<_>>();
            assert_eq!(!ips.is_empty(), expect, "DNS answers {typ}");
            if host == company {
                let vpn = system::vpn_routes(true)?;
                assert!(ips.iter().any(|ip| vpn
                    .office
                    .values()
                    .flatten()
                    .filter_map(|n| n.parse::<ipnet::IpNet>().ok())
                    .any(|n| n.contains(ip))));
            }
        }
        let expected = source.landing_ip(&cfg).ok_or("no ISP exit")?;
        assert_eq!(system::egress(plan.isp_port), Some(expected));
        let normal = system::egress(plan.port).ok_or("no proxy exit")?;
        assert_ne!(normal, expected);
        Ok(())
    }

    #[test]
    #[ignore = "bundled core with temporary loopback listeners"]
    fn mac_line_probe_releases_ports() -> Result<(), String> {
        let samples = probe_lines(
            &storage::bundled_core(),
            vec![json!({"type":"direct","tag":"test"})],
            &["test".into(), "test".into(), "test".into()],
            ProbeDns::default(),
            |port| Some(port.into()),
        )?;
        assert_eq!(samples.len(), 3);
        for port in samples {
            std::net::TcpListener::bind(("127.0.0.1", port.unwrap() as u16)).unwrap();
        }
        Ok(())
    }

    #[test]
    #[ignore = "bundled core with synthetic loopback selectors and no system settings"]
    fn mac_loopback_switch() -> Result<(), String> {
        use std::net::TcpListener;
        let bind = || TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let (a, b) = (bind(), bind());
        let (normal, fixed) = (
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        );
        let group = |tag| json!({"type":"selector","tag":tag,"default":"x","outbounds":["x","y"]});
        let config = json!({
            "log":{"level":"warn"},
            "inbounds":[
                {"type":"mixed","tag":"normal","listen":"127.0.0.1","listen_port":normal},
                {"type":"mixed","tag":"fixed","listen":"127.0.0.1","listen_port":fixed}],
            "outbounds":[group("proxy"),group("isp"),{"type":"direct","tag":"x"},{"type":"direct","tag":"y"}],
            "route":{"rules":[{"inbound":["fixed"],"outbound":"isp"}],"final":"proxy"}
        });
        drop((a, b));
        let mut run = start(&storage::bundled_core(), &config, false, [normal, fixed])?;
        run.select("proxy", "y")?;
        run.select("isp", "y")?;
        assert!(run.select("proxy", "missing").is_err());
        run.select("proxy", "x")?;
        run.stop()
    }
}
