use sysinfo::Networks;

use super::{Counters, InterfaceCounters};

pub(super) type InterfaceKey = String;

pub(super) fn read() -> Option<Vec<InterfaceCounters>> {
    // A fresh list avoids retaining stale values if sysinfo cannot refresh a counter.
    let interfaces = Networks::new_with_refreshed_list()
        .iter()
        .map(|(name, data)| InterfaceCounters {
            key: name.clone(),
            label: match name.as_str() {
                n if n.starts_with("utun") || n.starts_with("ppp") => "VPN 网卡",
                n if n.starts_with("lo") => "回环接口",
                n if n.starts_with("en") => "以太网 / 无线网络",
                _ => "网络接口",
            },
            counters: Counters {
                rx: data.total_received(),
                tx: data.total_transmitted(),
            },
        })
        .collect();
    Some(interfaces)
}
