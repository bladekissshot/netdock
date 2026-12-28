use super::{dns, Arc, IpNet, Mutex};
#[cfg(windows)]
use crate::singbox::{ipv6, system::Routes};
#[cfg(target_os = "macos")]
use libc::{AF_INET, AF_INET6};
use serde::Serialize;
use simple_dns::{Name, Packet, Question, CLASS, TYPE};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpSocket,
    task::JoinSet,
    time::{sleep, timeout},
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::*;

const SITES: [&str; 3] = ["www.qq.com", "www.baidu.com", "www.163.com"];
const PERIOD: u64 = 300;
const RETRY: u64 = 5;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Status {
    Checking,
    Healthy,
    Suspect,
    Degraded,
    Recovering,
    Unknown,
    Forced,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Health {
    status: Status,
    pub(super) fallback: bool,
    no_ipv6_route: bool,
    streak: u8,
    v4: u8,
    v6: u8,
    at: u64,
}

#[derive(Default, Debug)]
struct Sample {
    v4: u8,
    v6: u8,
    attempted6: u8,
    no_ipv6_route: bool,
}

impl Health {
    pub(super) fn new(forced: bool) -> Self {
        Self {
            status: if forced {
                Status::Forced
            } else {
                Status::Checking
            },
            fallback: forced,
            no_ipv6_route: false,
            streak: 0,
            v4: 0,
            v6: 0,
            at: 0,
        }
    }
    fn record(&mut self, s: Sample) -> u64 {
        self.at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.v4 = s.v4;
        self.v6 = s.v6;
        self.no_ipv6_route = s.no_ipv6_route;
        // A missing physical default is conclusive even when DNS has no AAAA.
        // Failed route queries and ambiguous interfaces never set this flag.
        if s.no_ipv6_route && s.v4 >= 2 {
            self.fallback = true;
            self.status = Status::Degraded;
            self.streak = 0;
            return PERIOD;
        }
        if s.v6 >= 2 {
            if self.fallback {
                self.streak += 1;
                if self.streak < 2 {
                    self.status = Status::Recovering;
                    return RETRY;
                }
            }
            self.fallback = false;
            self.streak = 0;
            self.status = Status::Healthy;
        } else if s.v6 == 0 && s.attempted6 >= 2 && s.v4 >= 2 {
            if !self.fallback {
                self.streak += 1;
                if self.streak < 3 {
                    self.status = Status::Suspect;
                    return RETRY;
                }
            }
            self.fallback = true;
            self.streak = 0;
            self.status = Status::Degraded;
        } else {
            self.streak = 0;
            self.status = Status::Unknown;
            return 60;
        }
        PERIOD
    }
}

// A normal TCP connect inside the TUN can "succeed" before the physical
// connection even starts. Pin both families explicitly (Windows uses
// network byte order for IP_UNICAST_IF and host order for IPV6_UNICAST_IF).
async fn connect(ip: IpAddr, index: u32) -> Option<bool> {
    #[cfg(windows)]
    let (socket, level, opt, value) = if ip.is_ipv6() {
        (
            TcpSocket::new_v6().ok()?,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            index,
        )
    } else {
        (
            TcpSocket::new_v4().ok()?,
            IPPROTO_IP,
            IP_UNICAST_IF,
            index.to_be(),
        )
    };
    #[cfg(windows)]
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            opt,
            (&raw const value).cast(),
            4,
        )
    } != 0
    {
        return None;
    }
    #[cfg(target_os = "macos")]
    let socket = {
        use std::os::fd::AsRawFd;
        let (socket, level, option) = if ip.is_ipv6() {
            (
                TcpSocket::new_v6().ok()?,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
            )
        } else {
            (
                TcpSocket::new_v4().ok()?,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
            )
        };
        // Darwin takes the interface index in host byte order for both families.
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw const index).cast(),
                size_of_val(&index) as libc::socklen_t,
            )
        } != 0
        {
            return None;
        }
        socket
    };
    let result = timeout(
        Duration::from_secs(3),
        socket.connect(SocketAddr::new(ip, 443)),
    )
    .await;
    Some(matches!(result, Ok(Ok(_))))
}

async fn round(upstream: u16, excluded: Arc<Vec<IpNet>>) -> Sample {
    let mut sample = Sample::default();
    let mut tasks = JoinSet::new();
    for family in [AF_INET6, AF_INET] {
        let six = family == AF_INET6;
        #[cfg(windows)]
        let index = ipv6::physical_index(family);
        #[cfg(target_os = "macos")]
        let index = physical_default(family).map(|route| route.map(|(index, _)| index));
        let Ok(Some(index)) = index else {
            if six && matches!(index, Ok(None)) {
                sample.no_ipv6_route = true;
            }
            continue;
        };
        let kind = if six { TYPE::AAAA } else { TYPE::A };
        for host in SITES {
            let excluded = excluded.clone();
            tasks.spawn(async move {
                let question =
                    Question::new(Name::new(host).ok()?, kind.into(), CLASS::IN.into(), false);
                let data = dns::lookup(upstream, question, Duration::from_secs(3)).await?;
                let packet = Packet::parse(&data).ok()?;
                let ip = *dns::addresses(&packet, kind, &excluded).first()?;
                let ok = connect(ip, index).await?;
                Some((six, ok))
            });
        }
    }
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some((six, ok))) = result {
            if six {
                sample.attempted6 += 1;
                sample.v6 += u8::from(ok)
            } else {
                sample.v4 += u8::from(ok)
            }
        }
    }
    sample
}

// Compare only physical defaults and their on-link prefixes. A VPN adding
// routes or the lifetime of an RA counting down must not trigger new probes.
#[cfg(windows)]
fn network() -> Option<Vec<(u32, u8, [u8; 16])>> {
    let table = Routes::read(AF_UNSPEC)?;
    let mut key = vec![];
    for family in [AF_INET, AF_INET6] {
        let Some(index) = ipv6::physical_index(family).ok()? else {
            continue;
        };
        for r in table
            .rows()
            .iter()
            .filter(|r| r.InterfaceIndex == index && r.ValidLifetime != 0)
        {
            let prefix = r.DestinationPrefix;
            let bits = prefix.PrefixLength;
            if unsafe { prefix.Prefix.si_family } != family
                || bits >= if family == AF_INET { 32 } else { 128 }
            {
                continue;
            }
            let addr = if bits == 0 { r.NextHop } else { prefix.Prefix };
            let mut data = [0; 16];
            unsafe {
                if family == AF_INET6 {
                    data = addr.Ipv6.sin6_addr.u.Byte
                } else {
                    data[..4].copy_from_slice(&addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
                }
            }
            key.push((index, bits, data));
        }
    }
    key.sort_unstable();
    Some(key)
}

// A scoped utun default may precede the physical route. Only consider
// Ethernet/Wi-Fi devices, and skip a probe when the route table is unavailable.
#[cfg(target_os = "macos")]
fn physical_default(family: i32) -> Result<Option<(u32, String)>, ()> {
    let family = if family == AF_INET { "inet" } else { "inet6" };
    let routes = super::super::system::route_table(family).map_err(|_| ())?;
    for line in routes.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("default") {
            continue;
        }
        let gateway = fields.next().ok_or(())?;
        let flags = fields.next().ok_or(())?;
        let name = fields.next().ok_or(())?;
        if !flags.contains('U') || !name.starts_with("en") {
            continue;
        }
        let device = std::ffi::CString::new(name).map_err(|_| ())?;
        let index = unsafe { libc::if_nametoindex(device.as_ptr()) };
        if index == 0 {
            return Err(());
        }
        return Ok(Some((index, gateway.to_owned())));
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn network() -> Option<Vec<(u32, String)>> {
    Some(
        [
            physical_default(AF_INET).ok()?,
            physical_default(AF_INET6).ok()?,
        ]
        .into_iter()
        .flatten()
        .collect(),
    )
}

pub(super) async fn monitor(state: Arc<Mutex<Health>>, port: u16, excluded: Arc<Vec<IpNet>>) {
    let mut current = network();
    loop {
        let start = SystemTime::now();
        let sample = round(port, excluded.clone()).await;
        let next = network();
        let seconds = if next != current || start.elapsed().unwrap_or_default().as_secs() > 15 {
            current = next;
            state.lock().unwrap_or_else(|e| e.into_inner()).streak = 0;
            RETRY
        } else {
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(sample)
        };
        let mut remaining = seconds;
        while remaining > 0 {
            let step = remaining.min(10);
            let before = SystemTime::now();
            sleep(Duration::from_secs(step)).await;
            let next = network();
            if next != current || before.elapsed().map_or(true, |t| t.as_secs() > step + 5) {
                current = next;
                let mut h = state.lock().unwrap_or_else(|e| e.into_inner());
                h.streak = 0;
                h.status = Status::Checking;
                h.no_ipv6_route = false;
                break;
            }
            remaining -= step;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(v4: u8, v6: u8) -> Sample {
        Sample {
            v4,
            v6,
            attempted6: 3,
            ..Sample::default()
        }
    }
    #[test]
    fn missing_route_requires_working_ipv4_then_recovers_normally() {
        let mut h = Health::new(false);
        for v4 in [0, 1, 2] {
            h.record(Sample {
                v4,
                no_ipv6_route: true,
                ..Sample::default()
            });
            assert_eq!(h.fallback, v4 >= 2);
        }
        assert_eq!(serde_json::to_value(&h).unwrap()["noIpv6Route"], true);
        assert_eq!(h.record(sample(3, 2)), RETRY);
        assert!(h.fallback && !h.no_ipv6_route);
        assert_eq!(h.record(sample(3, 2)), PERIOD);
        assert!(!h.fallback);
    }

    #[test]
    fn three_failures_then_two_successes() {
        let mut h = Health::new(false);
        for i in 1..=3 {
            h.record(sample(3, 0));
            assert_eq!(h.fallback, i == 3);
        }
        assert_eq!(h.status, Status::Degraded);
        assert_eq!(h.record(sample(3, 0)), PERIOD);
        assert_eq!(h.record(sample(2, 2)), RETRY);
        assert!(h.fallback);
        assert_eq!(h.status, Status::Recovering);
        h.record(sample(3, 0));
        h.record(sample(3, 3));
        assert!(h.fallback);
        assert_eq!(h.record(sample(3, 3)), PERIOD);
        assert!(!h.fallback);
        assert_eq!(h.status, Status::Healthy);
    }
    #[test]
    fn outage_partial_failure_and_missing_dns_do_not_trigger() {
        for unsure in [
            sample(0, 0),
            sample(1, 0),
            sample(3, 1),
            Sample {
                v4: 3,
                v6: 0,
                attempted6: 1,
                ..Sample::default()
            },
        ] {
            let mut h = Health::new(false);
            h.record(sample(2, 0));
            h.record(sample(3, 0));
            h.record(unsure);
            assert_eq!(h.status, Status::Unknown);
            h.record(sample(3, 0));
            assert!(!h.fallback);
            assert_eq!(h.streak, 1);
        }
    }
}
