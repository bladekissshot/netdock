//! Verify the managed data path without contacting a public resolver.
use super::{runtime, system::TUN_PEER};
use serde_json::{json, Value};
use simple_dns::{rdata::RData, Name, Packet, PacketFlag, Question, CLASS, TYPE};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    path::Path,
    thread,
    time::{Duration, Instant},
};

const PROBE: &str = "health.netdock.invalid";
const TIMEOUT: Duration = Duration::from_millis(500);
const FAILED: &str = "TUN 网关未通过 TCP 和 UDP 自检，请检查网卡和路由";

pub(super) fn install(cfg: &mut Value) -> Result<(), String> {
    cfg["dns"]["rules"].as_array_mut().ok_or(FAILED)?.insert(
        0,
        json!({"inbound":["app-tun"],"domain":[PROBE],"query_type":["A"],
            "action":"predefined","rcode":"NOERROR","answer":[format!("{PROBE}. 1 IN A 127.0.0.1")]}),
    );
    Ok(())
}

#[cfg(windows)]
fn routed() -> bool {
    use windows_sys::Win32::{
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::{AF_INET, SOCKADDR_INET},
    };
    let mut dst = SOCKADDR_INET::default();
    let peer: Ipv4Addr = TUN_PEER.parse().unwrap();
    let mut row = MIB_IF_ROW2::default();
    unsafe {
        dst.Ipv4.sin_family = AF_INET;
        dst.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(peer.octets());
        if GetBestInterfaceEx((&raw const dst).cast(), &mut row.InterfaceIndex) != 0
            || GetIfEntry2(&mut row) != 0
            || row.OperStatus != IfOperStatusUp
        {
            return false;
        }
    }
    String::from_utf16_lossy(&row.Alias)
        .trim_end_matches('\0')
        .eq_ignore_ascii_case("NetDock-TUN")
}

#[cfg(target_os = "macos")]
fn routed() -> bool {
    use std::process::Command;
    let index = super::system::managed_tun_index();
    if index == 0 {
        return false;
    }
    let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", TUN_PEER])
        .output()
    else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("interface: "))
        .filter(|s| s.starts_with("utun"))
        .any(|s| {
            std::ffi::CString::new(s)
                .is_ok_and(|name| unsafe { libc::if_nametoindex(name.as_ptr()) } == index)
        })
}

fn probe(addr: SocketAddr) -> Option<()> {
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
            && r.rcode() == simple_dns::RCODE::NoError
            && r.questions.len() == 1
            && r.questions[0].qname == q.questions[0].qname
            && r.questions[0].qtype == q.questions[0].qtype
            && r.answers.iter().any(|a| {
                a.name == q.questions[0].qname
                    && matches!(&a.rdata,RData::A(v) if v.address==0x7f000001)
            }))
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

fn healthy() -> bool {
    routed() && probe(SocketAddr::new(TUN_PEER.parse().unwrap(), 53)).is_some()
}

pub(super) fn use_gvisor(config: &mut Value) -> Result<(), String> {
    // Windows can insert its extra WinINet listener before the adapter.
    let tun = config["inbounds"]
        .as_array_mut()
        .ok_or(FAILED)?
        .iter_mut()
        .find(|i| i["type"] == "tun" && i["tag"] == "app-tun")
        .ok_or(FAILED)?;
    tun["stack"] = json!("gvisor");
    Ok(())
}

pub(super) fn start(
    exe: &Path,
    live: &mut Value,
    ports: [u16; 2],
) -> Result<runtime::Running, String> {
    for retry in [false, true] {
        if retry {
            use_gvisor(live)?;
        }
        let mut running = runtime::start(exe, live, true, ports)?;
        for attempt in 0..4 {
            if attempt > 0 {
                thread::sleep(Duration::from_millis(250));
            }
            if healthy() {
                return Ok(running);
            }
        }
        running.stop()?;
    }
    Err(FAILED.into())
}

fn listener(port: u16) -> std::io::Result<bool> {
    let mut tcp = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIMEOUT)?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    tcp.write_all(&[5, 1, 0])?;
    let mut response = [0; 2];
    tcp.read_exact(&mut response)?;
    Ok(response == [5, 0])
}

pub(super) fn check(ports: [u16; 2]) -> bool {
    healthy()
        && ports
            .into_iter()
            .all(|port| listener(port).unwrap_or(false))
}

#[derive(Default)]
pub(super) struct Watch {
    last: Option<Instant>,
    missed: bool,
}

impl Watch {
    pub(super) fn due(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(15))
        {
            return false;
        }
        self.last = Some(now);
        true
    }

    pub(super) fn failed(&mut self, ok: bool) -> bool {
        let failed = self.missed && !ok;
        self.missed = !ok && !failed;
        failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn recovery_requires_two_consecutive_samples() {
        let mut watch = Watch::default();
        let now = Instant::now();
        assert!(watch.due(now));
        assert!(!watch.due(now + Duration::from_secs(14)));
        assert!(watch.due(now + Duration::from_secs(15)));
        assert!(!watch.failed(false));
        assert!(!watch.failed(true));
        assert!(!watch.failed(false));
        assert!(watch.failed(false));
        assert!(!watch.failed(false));
    }

    #[test]
    fn retry_only_changes_the_tun_inbound() {
        let mut cfg = json!({"inbounds":[{"tag":"normal"},{"tag":"fixed"},
            {"type":"mixed","tag":"wininet"},{"type":"tun","tag":"app-tun","stack":"mixed"},
            {"type":"direct","tag":"nd-dns-return"}]});
        let mut expected = cfg.clone();
        expected["inbounds"][3]["stack"] = json!("gvisor");
        use_gvisor(&mut cfg).unwrap();
        assert_eq!(cfg, expected);
        assert!(use_gvisor(&mut json!({"inbounds":[]})).is_err());
    }

    #[test]
    fn listener_requires_a_socks_handshake() {
        for method in [0, 255] {
            let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut stream, _) = socket.accept().unwrap();
                let mut input = [0; 3];
                stream.read_exact(&mut input).unwrap();
                assert_eq!(input, [5, 1, 0]);
                stream.write_all(&[5, method]).unwrap();
            });
            assert_eq!(listener(port).unwrap(), method == 0);
            server.join().unwrap();
        }
    }

    #[test]
    #[ignore = "pinned sing-box with an isolated loopback DNS gateway, no TUN or system changes"]
    fn local_gateway_probe() -> Result<(), String> {
        use super::super::storage;
        #[cfg(windows)]
        let exe = storage::exe(Path::new(
            &std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?,
        ));
        #[cfg(target_os = "macos")]
        let exe = storage::bundled_core();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).unwrap();
        let mut cfg = json!({
            "inbounds":[{"type":"direct","tag":"app-tun","listen":"127.0.0.1","listen_port":addr.port()}],
            "dns":{"servers":[{"type":"local","tag":"local"}],"rules":[]},
            "route":{"rules":[{"inbound":["app-tun"],"action":"hijack-dns"}]}
        });
        install(&mut cfg)?;
        runtime::check(&exe, &cfg)?;
        drop((tcp, udp));
        let _core = runtime::test_dns_core(&exe, &cfg)?;
        for _ in 0..15 {
            thread::sleep(Duration::from_millis(100));
            if probe(addr).is_some() {
                return Ok(());
            }
        }
        Err(FAILED.into())
    }
}
