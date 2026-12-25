//! One-shot reconciliation of the physical IPv6 uplink. A weak sender can
//! route even a source-bound direct connection back into the TUN.
use super::{runtime, startup, system::Routes};
use std::{os::windows::io::AsRawHandle, process::Stdio};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    NetworkManagement::{
        IpHelper::*,
        Ndis::{IfOperStatusUp, TUNNEL_TYPE_NONE},
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::WaitForSingleObject,
    UI::Shell::IsUserAnAdmin,
};

const SWITCH: &str = "--netdock-check-ipv6";
const CHECK: &str = "无法核对 IPv6 默认网卡";
const REPAIR: &str = "IPv6 弱主机发送未关闭，直连可能超时";

#[derive(Clone, Copy, Debug, PartialEq)]
struct Uplink {
    index: u32,
    cost: u64,
    weak_send: bool,
    router: bool,
}

fn candidate(
    route: &MIB_IPFORWARD_ROW2,
    nic: &MIB_IF_ROW2,
    ip: &MIB_IPINTERFACE_ROW,
) -> Option<Uplink> {
    const HARDWARE: u8 = 1;
    if route.DestinationPrefix.PrefixLength != 0
        || !matches!(ip.Family, AF_INET | AF_INET6)
        || ip.Family != unsafe { route.DestinationPrefix.Prefix.si_family }
        || nic.OperStatus != IfOperStatusUp
        || !ip.Connected
        || ip.DisableDefaultRoutes
        || nic.InterfaceAndOperStatusFlags._bitfield & HARDWARE == 0
        || nic.TunnelType != TUNNEL_TYPE_NONE
        || !matches!(nic.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
    {
        return None;
    }
    Some(Uplink {
        index: ip.InterfaceIndex,
        cost: u64::from(route.Metric) + u64::from(ip.Metric),
        weak_send: ip.WeakHostSend,
        router: ip.ForwardingEnabled || ip.AdvertisingEnabled,
    })
}

fn preferred(links: &[Uplink]) -> Option<Uplink> {
    let best = links.iter().min_by_key(|l| l.cost)?;
    // A shared uplink must not cause a standby adapter to be modified.
    if best.router {
        return None;
    }
    // Several routers on a single link are fine. Never guess between NICs.
    links
        .iter()
        .all(|l| l.cost != best.cost || l.index == best.index)
        .then_some(*best)
}

fn inspect() -> Result<Option<Uplink>, &'static str> {
    Ok(preferred(&links(AF_INET6)?))
}

fn links(family: u16) -> Result<Vec<Uplink>, &'static str> {
    let routes = Routes::read(family).ok_or(CHECK)?;
    let mut links = Vec::new();
    for route in routes
        .rows()
        .iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0 && r.ValidLifetime != 0)
    {
        let mut nic = MIB_IF_ROW2 {
            InterfaceLuid: route.InterfaceLuid,
            ..Default::default()
        };
        let mut ip = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: route.InterfaceLuid,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut nic) } != 0 || unsafe { GetIpInterfaceEntry(&mut ip) } != 0 {
            return Err(CHECK);
        }
        if let Some(link) = candidate(route, &nic, &ip) {
            links.push(link);
        }
    }
    Ok(links)
}

pub(super) fn physical_index(family: u16) -> Result<Option<u32>, &'static str> {
    let candidates = links(family)?;
    // An absent default means this family can't reach the internet. A tied
    // default or forwarding interface is indeterminate, not a failed probe.
    if candidates.is_empty() {
        return Ok(None);
    }
    preferred(&candidates)
        .map(|link| Some(link.index))
        .ok_or(CHECK)
}

fn arguments(index: u32) -> [String; 7] {
    [
        "interface".into(),
        "ipv6".into(),
        "set".into(),
        "interface".into(),
        format!("interface={index}"),
        "weakhostsend=disabled".into(),
        "store=active".into(),
    ]
}

fn repair() -> Result<(), &'static str> {
    if cfg!(test) || tauri::is_dev() || unsafe { IsUserAnAdmin() } == 0 {
        return Err(REPAIR);
    }
    // Resolve again after elevation. Do not accept a target NIC from the caller.
    let Some(link) = inspect()?.filter(|l| l.weak_send) else {
        return Ok(());
    };
    let mut child = startup::binary("netsh.exe")
        .ok_or(REPAIR)?
        .args(arguments(link.index))
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| REPAIR)?;
    if unsafe { WaitForSingleObject(child.as_raw_handle(), 3000) } != WAIT_OBJECT_0 {
        let _ = child.kill();
        return Err(REPAIR);
    }
    if !child.wait().is_ok_and(|s| s.success()) {
        return Err(REPAIR);
    }
    Ok(())
}

pub(super) fn on_tun_ready() {
    // Already elevated. The desktop verifies the result independently. A
    // failed adjustment must not take down an otherwise healthy proxy.
    let _ = repair();
}

pub(crate) fn worker() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|a| a == SWITCH) {
        std::process::exit(if args.next().is_none() && repair().is_ok() {
            0
        } else {
            1
        });
    }
}

fn request_repair() -> Result<(), &'static str> {
    if unsafe { IsUserAnAdmin() } != 0 {
        return repair();
    }
    let worker = runtime::elevate(SWITCH).map_err(|_| REPAIR)?;
    if unsafe { WaitForSingleObject(worker.as_raw_handle(), 5000) } != WAIT_OBJECT_0 {
        return Err(REPAIR);
    }
    Ok(())
}

fn reconcile(
    tun_requested: bool,
    mut read: impl FnMut() -> Result<Option<Uplink>, &'static str>,
    request: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let Some(link) = read()?.filter(|l| l.weak_send) else {
        return Ok(());
    };
    // Never prompt twice, including when the initial TUN request was declined.
    if tun_requested {
        return Err(REPAIR);
    }
    request()?;
    match read()? {
        Some(after) if after.index == link.index && !after.weak_send => Ok(()),
        _ => Err(REPAIR),
    }
}

pub(super) fn reconcile_on_open(tun_requested: bool) -> Result<(), &'static str> {
    reconcile(tun_requested, inspect, request_repair)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: Uplink = Uplink {
        index: 22,
        cost: 276,
        weak_send: true,
        router: false,
    };
    const FIXED: Uplink = Uplink {
        weak_send: false,
        ..UP
    };

    #[test]
    fn only_physical_ipv6_default_without_forwarding() {
        let mut route = MIB_IPFORWARD_ROW2 {
            Metric: 256,
            ..Default::default()
        };
        route.DestinationPrefix.Prefix.si_family = AF_INET6;
        let mut nic = MIB_IF_ROW2 {
            OperStatus: IfOperStatusUp,
            Type: IF_TYPE_ETHERNET_CSMACD,
            ..Default::default()
        };
        nic.InterfaceAndOperStatusFlags._bitfield = 1;
        let mut ip = MIB_IPINTERFACE_ROW {
            InterfaceIndex: 22,
            Family: AF_INET6,
            Connected: true,
            Metric: 20,
            WeakHostSend: true,
            ..Default::default()
        };
        assert_eq!(candidate(&route, &nic, &ip), Some(UP));
        nic.Type = IF_TYPE_IEEE80211;
        assert_eq!(candidate(&route, &nic, &ip), Some(UP));
        nic.Type = IF_TYPE_TUNNEL;
        assert_eq!(candidate(&route, &nic, &ip), None);
        nic.Type = IF_TYPE_ETHERNET_CSMACD;
        nic.InterfaceAndOperStatusFlags._bitfield = 0;
        assert_eq!(candidate(&route, &nic, &ip), None);
        nic.InterfaceAndOperStatusFlags._bitfield = 1;
        ip.ForwardingEnabled = true;
        let shared = candidate(&route, &nic, &ip).unwrap();
        assert_eq!(
            preferred(&[
                shared,
                Uplink {
                    index: 9,
                    cost: 300,
                    ..UP
                }
            ]),
            None
        );
        ip.ForwardingEnabled = false;
        route.DestinationPrefix.PrefixLength = 1;
        assert_eq!(candidate(&route, &nic, &ip), None);
        route.DestinationPrefix.PrefixLength = 0;
        ip.Family = windows_sys::Win32::Networking::WinSock::AF_INET;
        assert_eq!(candidate(&route, &nic, &ip), None);
    }

    #[test]
    fn avoid_ambiguous_or_secondary_interfaces() {
        let second = Uplink { index: 9, ..UP };
        assert_eq!(preferred(&[]), None);
        assert_eq!(preferred(&[UP, UP]), Some(UP));
        assert_eq!(preferred(&[UP, second]), None);
        assert_eq!(
            preferred(&[
                Uplink {
                    cost: 300,
                    ..second
                },
                FIXED
            ]),
            Some(FIXED)
        );
    }

    #[test]
    fn no_redundant_elevation_or_retry() {
        let unexpected = || -> Result<(), &'static str> { panic!("unexpected UAC") };
        assert_eq!(reconcile(false, || Ok(None), unexpected), Ok(()));
        assert_eq!(reconcile(false, || Ok(Some(FIXED)), unexpected), Ok(()));
        assert_eq!(reconcile(true, || Ok(Some(UP)), unexpected), Err(REPAIR));
        assert_eq!(reconcile(false, || Err(CHECK), unexpected), Err(CHECK));
        assert_eq!(
            reconcile(false, || Ok(Some(UP)), || Err(REPAIR)),
            Err(REPAIR)
        );
    }

    #[test]
    fn repairs_only_active_send_and_checks_result() {
        assert_eq!(
            arguments(22),
            [
                "interface",
                "ipv6",
                "set",
                "interface",
                "interface=22",
                "weakhostsend=disabled",
                "store=active"
            ]
        );
        let mut states = [UP, FIXED].into_iter();
        assert_eq!(reconcile(false, || Ok(states.next()), || Ok(())), Ok(()));
        assert_eq!(reconcile(false, || Ok(Some(UP)), || Ok(())), Err(REPAIR));
    }

    #[test]
    #[ignore = "read-only check of the current Windows IPv6 uplink"]
    fn local_ipv6_uplink() {
        let link = inspect().unwrap().expect("no unique physical default");
        eprintln!("IPv6 uplink: {link:?}");
        assert!(!link.weak_send);
    }
}
