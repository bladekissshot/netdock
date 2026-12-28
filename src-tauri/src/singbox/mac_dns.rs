//! Darwin's mixed stack needs a routed peer for TCP NAT as well as DNS.
//! The v1 service owns routes and proxy settings. DNS belongs to a separate,
//! short-lived user session and must not be left pointing at a dead tunnel.
use super::{
    storage,
    system::{self, VpnRoutes, TUN_PEER},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use simple_dns::{rdata::RData, Name, Packet, PacketFlag, Question, CLASS, TYPE};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const PROBE: &str = "health.netdock.invalid";
const INVALID: &str = "无法建立 TUN 分流 DNS";
const TIMEOUT: Duration = Duration::from_millis(500);
const LEASE: &str = "system-dns.restore.json";

fn office_resolver(vpn: &VpnRoutes, resolvers: &str) -> Option<Value> {
    for line in resolvers.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(ip) = fields.next().and_then(|v| v.parse::<IpAddr>().ok()) else {
            continue;
        };
        let matched = vpn
            .office
            .iter()
            .flat_map(|(name, routes)| {
                routes
                    .iter()
                    .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
                    .map(move |n| (name, n))
            })
            .filter(|(_, net)| net.contains(&ip))
            .max_by_key(|(_, net)| net.prefix_len());
        if let Some((name, _)) = matched {
            return Some(
                json!({"tag":"oc-local","type":"udp","server":ip.to_string(),"bind_interface":name}),
            );
        }
    }
    None
}

fn routed_dns(vpn: &VpnRoutes) -> Option<Value> {
    let text = fs::read_to_string("/etc/resolv.conf").ok()?;
    if let Some(v) = office_resolver(vpn, &text) {
        return Some(v);
    }
    // Recompiling live rules must not make the tunnel its own resolver.
    if !text.split_whitespace().any(|s| s == TUN_PEER) {
        return None;
    }
    let dir = data_dir()?;
    let lease: Lease = storage::read(&dir.join(LEASE)).ok()?;
    if system::service_name(None).ok()?.0 != lease.service {
        return None;
    }
    let previous = lease
        .before
        .iter()
        .map(|ip| format!("nameserver {ip}"))
        .collect::<Vec<_>>()
        .join("\n");
    office_resolver(vpn, &previous)
}

pub(super) fn resolver_changed(cfg: &Value, vpn: &VpnRoutes) -> bool {
    let current = cfg["dns"]["servers"]
        .as_array()
        .and_then(|s| s.iter().find(|o| o["tag"] == "oc-local"));
    routed_dns(vpn).is_some_and(|new| current != Some(&new))
}

pub(super) fn configure(cfg: &mut Value, vpn: &VpnRoutes) -> Result<(), String> {
    let servers = cfg["dns"]["servers"].as_array_mut().ok_or(INVALID)?;
    if let Some(oc) = servers.iter_mut().find(|s| s["tag"] == "oc-local") {
        // The macOS default resolver is about to become our own gateway.
        // Bind the corporate resolver to the interface that owns its route.
        if let Some(server) = routed_dns(vpn) {
            *oc = server;
        }
    }
    let rules = cfg["dns"]["rules"].as_array_mut().ok_or(INVALID)?;
    rules.insert(
        0,
        json!({"inbound":["app-tun"],"domain":[PROBE],"query_type":["A"],
        "action":"predefined","rcode":"NOERROR","answer":[format!("{PROBE}. 1 IN A 127.0.0.1")]}),
    );
    // Route DNS sent to public resolvers through the same rules. Private
    // resolvers and OC addresses remain outside the TUN. Guard UDP reentry first.
    let route = cfg["route"]["rules"].as_array_mut().ok_or(INVALID)?;
    let guard = route
        .iter()
        .position(|r| r["method"] == "drop" && r["inbound"] == json!(["app-tun"]))
        .ok_or(INVALID)?;
    route.insert(
        guard + 1,
        json!({"inbound":["app-tun"],"port":53,"action":"hijack-dns"}),
    );
    Ok(())
}

// The ordinary A query and the AAAA filter's two return queries must use
// the same upstream policy. The return inbound never re-enters the filter.
pub(super) fn split_queries(rules: &mut Vec<Value>) {
    if !rules.iter().any(|r| r["domain"] == json!([PROBE])) {
        return;
    }
    rules.retain(|r| {
        r["inbound"] != json!(["nd-dns-return"])
            && !(r["inbound"] == json!(["app-tun"])
                && r["server"].is_string()
                && r["server"] != "nd-aaaa")
    });
    let Some(at) = rules.iter().position(|r| r["server"] == "nd-aaaa") else {
        return;
    };
    let filter = rules.remove(at);
    // OC must retain native split answers. ISP names are checked using
    // their own DoH even during downgrade, never the mainland resolver.
    let first = rules
        .iter()
        .position(|r| r["domain"] == json!([PROBE]))
        .map_or(0, |i| i + 1);
    let after_office = rules
        .iter()
        .position(|r| r["server"] == "oc-local")
        .map_or(first, |i| i + 1);
    rules.insert(first.max(after_office), filter);
}

pub(super) fn has_office(cfg: &Value) -> bool {
    cfg["dns"]["servers"].as_array().is_some_and(|s| {
        s.iter()
            .any(|o| o["tag"] == "oc-local" && o["type"] != "local")
    })
}

pub(super) fn can_manage(cfg: &Value) -> bool {
    let Some(servers) = cfg["dns"]["servers"].as_array() else {
        return false;
    };
    servers
        .iter()
        .all(|s| s["type"] != "local" || s["tag"] == "normal-local")
}

pub(super) fn probe(addr: SocketAddr) -> Option<()> {
    let mut q = Packet::new_query(uuid::Uuid::new_v4().as_u128() as u16);
    q.set_flags(PacketFlag::RECURSION_DESIRED);
    q.questions.push(Question::new(
        Name::new(PROBE).ok()?,
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    let wire = q.build_bytes_vec().ok()?;
    let check = |data: &[u8]| -> Option<()> {
        let r = Packet::parse(data).ok()?;
        (r.id() == q.id()
            && r.has_flags(PacketFlag::RESPONSE)
            && r.answers
                .iter()
                .any(|a| matches!(&a.rdata,RData::A(v) if v.address==0x7f000001)))
        .then_some(())
    };
    let mut buf = [0u8; 2048];
    let udp = UdpSocket::bind("0.0.0.0:0").ok()?;
    udp.set_read_timeout(Some(TIMEOUT)).ok()?;
    udp.connect(addr).ok()?;
    udp.send(&wire).ok()?;
    let n = udp.recv(&mut buf).ok()?;
    check(&buf[..n])?;
    let mut tcp = TcpStream::connect_timeout(&addr, TIMEOUT).ok()?;
    tcp.set_read_timeout(Some(TIMEOUT)).ok()?;
    tcp.set_write_timeout(Some(TIMEOUT)).ok()?;
    tcp.write_all(&(wire.len() as u16).to_be_bytes()).ok()?;
    tcp.write_all(&wire).ok()?;
    let mut len = [0; 2];
    tcp.read_exact(&mut len).ok()?;
    let data = buf.get_mut(..u16::from_be_bytes(len) as usize)?;
    tcp.read_exact(data).ok()?;
    check(data)
}

pub(super) fn healthy() -> bool {
    let index = system::managed_tun_index();
    if index == 0 {
        return false;
    }
    let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", TUN_PEER])
        .output()
    else {
        return false;
    };
    let own = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("interface: "))
        .filter(|s| s.starts_with("utun"))
        .any(|s| {
            std::ffi::CString::new(s)
                .is_ok_and(|name| unsafe { libc::if_nametoindex(name.as_ptr()) } == index)
        });
    own && probe(SocketAddr::new(TUN_PEER.parse().unwrap(), 53)).is_some()
}

#[derive(Serialize, Deserialize)]
struct Lease {
    service: String,
    before: Vec<IpAddr>,
}

fn setup(args: &[&str]) -> Result<String, String> {
    let out = Command::new("/usr/sbin/networksetup")
        .env("LC_ALL", "C")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| INVALID)?;
    if !out.status.success() {
        return Err(INVALID.into());
    }
    String::from_utf8(out.stdout).map_err(|_| INVALID.into())
}

pub(super) fn servers(name: &str) -> Result<Vec<IpAddr>, String> {
    let output = setup(&["-getdnsservers", name])?;
    if output.starts_with("There aren't any DNS Servers set on ") {
        return Ok(vec![]);
    }
    if output.trim().is_empty() {
        return Err(INVALID.into());
    }
    output
        .lines()
        .map(|line| line.trim().parse().map_err(|_| INVALID.into()))
        .collect()
}

fn set(name: &str, ips: &[IpAddr]) -> Result<(), String> {
    let values: Vec<_> = ips.iter().map(ToString::to_string).collect();
    let mut args = vec!["-setdnsservers", name];
    if values.is_empty() {
        args.push("Empty");
    } else {
        args.extend(values.iter().map(String::as_str));
    }
    setup(&args)?;
    if servers(name)? != ips {
        return Err(INVALID.into());
    }
    Ok(())
}

fn peer() -> [IpAddr; 1] {
    [TUN_PEER.parse().unwrap()]
}

pub(super) fn restore(dir: &Path) -> Result<(), String> {
    let path = dir.join(LEASE);
    if !path.try_exists().map_err(|_| INVALID)? {
        return Ok(());
    }
    let lease: Lease = storage::read(&path)?;
    let (_, name) = system::service_name(Some(&lease.service))?;
    if servers(&name)? == peer() {
        set(&name, &lease.before)?;
    }
    fs::remove_file(path).map_err(|_| INVALID.into())
}

fn run_guard(dir: &Path) -> Result<(), String> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("dns.lock"))
        .map_err(|_| INVALID)?;
    lock.try_lock().map_err(|_| INVALID)?;
    restore(dir)?;
    if !healthy() {
        return Err(INVALID.into());
    }
    let (service, name) = system::service_name(None)?;
    let before = servers(&name)?;
    if before.contains(&peer()[0]) {
        return Err(INVALID.into());
    }
    storage::save(
        &dir.join(LEASE),
        &Lease {
            service,
            before: before.clone(),
        },
    )?;
    let result = (|| {
        if servers(&name)? != before {
            return Err(INVALID.to_owned());
        }
        set(&name, &peer())?;
        std::io::stdout().write_all(&[1]).map_err(|_| INVALID)?;
        std::io::stdout().flush().map_err(|_| INVALID)?;
        // Pipe EOF on normal shutdown, parent crash or a lost supervisor.
        let _ = std::io::stdin().read_exact(&mut [0]);
        Ok(())
    })();
    restore(dir)?;
    result
}

fn data_dir() -> Option<PathBuf> {
    Some(
        PathBuf::from(std::env::var_os("HOME")?)
            .join("Library/Application Support/app.netdock.desktop/singbox"),
    )
}

pub(crate) fn guard_entry() {
    if std::env::args_os().nth(1).as_deref() != Some("--netdock-dns-guard".as_ref()) {
        return;
    }
    let Some(dir) = data_dir() else {
        std::process::exit(1)
    };
    std::process::exit(i32::from(run_guard(&dir).is_err()));
}

pub(super) struct Guard(Child);
impl Guard {
    pub(super) fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    pub(super) fn start(cfg: &Value) -> Result<Self, String> {
        if !can_manage(cfg) {
            return Err("未找到独立的 VPN 或直连解析器，保留系统 DNS".into());
        }
        let mut child = Command::new(std::env::current_exe().map_err(|_| INVALID)?)
            .arg("--netdock-dns-guard")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| INVALID)?;
        let mut ready = [0];
        let ok = child
            .stdout
            .take()
            .is_some_and(|mut pipe| pipe.read_exact(&mut ready).is_ok());
        let guard = Self(child);
        if !ok || ready != [1] {
            return Err("系统 DNS 接管未完成，已保留原解析设置".into());
        }
        Ok(guard)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.stdin.take();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_vpn_resolvers_can_answer_office_queries() {
        let mut vpn = VpnRoutes::default();
        vpn.office.insert("utun4".into(), vec!["10.0.0.0/8".into()]);
        vpn.office
            .insert("utun8".into(), vec!["10.0.0.5/32".into()]);
        assert!(office_resolver(&vpn, "nameserver 192.168.0.1").is_none());
        let dns = office_resolver(&vpn, "nameserver 192.168.0.1\nnameserver 10.0.0.5").unwrap();
        assert_eq!(dns["bind_interface"], "utun8");
        assert_eq!(dns["server"], "10.0.0.5");
        assert!(!can_manage(
            &json!({"dns":{"servers":[{"type":"local","tag":"oc-local"}]}})
        ));
    }

    #[test]
    fn corporate_dns_precedes_filter_and_return_queries_keep_isp() {
        let mut r = vec![
            json!({"inbound":["nd-dns-return"],"server":"direct"}),
            json!({"domain":[PROBE],"action":"predefined"}),
            json!({"server":"oc-local"}),
            json!({"server":"codex-isp-dns"}),
            json!({"inbound":["app-tun"],"server":"nd-aaaa"}),
            json!({"inbound":["app-tun"],"server":"direct"}),
            json!({"server":"remote"}),
        ];
        split_queries(&mut r);
        assert_eq!(r.len(), 5);
        assert_eq!(r[1]["server"], "oc-local");
        assert_eq!(r[2]["server"], "nd-aaaa");
        assert_eq!(r[3]["server"], "codex-isp-dns");
        assert_eq!(r[4]["server"], "remote");
    }
    #[test]
    fn peer_must_not_overlap_v1_private_exclusions() {
        let addr: IpAddr = system::TUN_ADDR.parse().unwrap();
        let net = ipnet::IpNet::new(addr, 30).unwrap();
        assert!(net.contains(&peer()[0]));
        for range in ["172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16"] {
            let range: ipnet::IpNet = range.parse().unwrap();
            assert!(!range.contains(&peer()[0]) && !range.contains(&addr));
        }
    }
}
