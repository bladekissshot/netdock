use std::{
    collections::HashMap,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

#[cfg(windows)]
#[path = "network/windows.rs"]
mod source;
#[cfg(not(windows))]
#[path = "network/sysinfo.rs"]
mod source;

use source::InterfaceKey;
#[cfg(windows)]
pub(crate) use source::Table;

#[cfg(windows)]
pub(crate) fn vpn_active() -> Option<bool> {
    source::read().map(|items| items.iter().any(|nic| nic.label == "VPN 网卡"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NetworkSnapshot {
    sampled_at: u64,
    interfaces: Vec<InterfaceRate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InterfaceRate {
    id: String,
    name: String,
    rx_bps: Option<f64>,
    tx_bps: Option<f64>,
}

#[derive(Clone, Copy)]
struct Counters {
    rx: u64,
    tx: u64,
}

struct InterfaceCounters {
    key: InterfaceKey,
    label: &'static str,
    counters: Counters,
}

struct Identity {
    ordinal: usize,
    label: &'static str,
}

#[derive(Default)]
pub(crate) struct NetworkSampler {
    identities: HashMap<InterfaceKey, Identity>,
    previous: HashMap<InterfaceKey, Counters>,
    last_sample: Option<Instant>,
}

impl NetworkSampler {
    pub(crate) fn snapshot(&mut self) -> Result<NetworkSnapshot, &'static str> {
        let Some(counters) = source::read() else {
            self.previous.clear();
            self.last_sample = None;
            return Err("无法读取本机网络接口");
        };
        let sampled_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Ok(NetworkSnapshot {
            sampled_at,
            interfaces: self.update(counters, Instant::now()),
        })
    }

    fn update(&mut self, mut observed: Vec<InterfaceCounters>, now: Instant) -> Vec<InterfaceRate> {
        let elapsed = self
            .last_sample
            .replace(now)
            .and_then(|before| now.checked_duration_since(before))
            .filter(|duration| !duration.is_zero())
            .map(|duration| duration.as_secs_f64());

        // Drop baselines for missing interfaces but retain their anonymous identities.
        let previous = std::mem::take(&mut self.previous);
        observed.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        let mut rates = Vec::with_capacity(observed.len());
        for InterfaceCounters {
            key,
            label,
            counters,
        } in observed
        {
            let ordinal = self.identities.len() + 1;
            let identity = self
                .identities
                .entry(key.clone())
                .or_insert(Identity { ordinal, label });
            let baseline = previous.get(&key).zip(elapsed);
            let rx_bps =
                baseline.and_then(|(old, secs)| bytes_per_second(counters.rx, old.rx, secs));
            let tx_bps =
                baseline.and_then(|(old, secs)| bytes_per_second(counters.tx, old.tx, secs));
            self.previous.insert(key, counters);
            rates.push((
                identity.ordinal,
                InterfaceRate {
                    id: format!("interface-{}", identity.ordinal),
                    name: format!("{} {}", identity.label, identity.ordinal),
                    rx_bps,
                    tx_bps,
                },
            ));
        }
        rates.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        rates.into_iter().map(|(_, rate)| rate).collect()
    }
}

fn bytes_per_second(current: u64, previous: u64, seconds: f64) -> Option<f64> {
    current
        .checked_sub(previous)
        .map(|bytes| bytes as f64 / seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn counters(index: u32, label: &'static str, rx: u64, tx: u64) -> InterfaceCounters {
        #[cfg(windows)]
        let key = InterfaceKey::Index(index);
        #[cfg(not(windows))]
        let key = format!("private-device-name-{index}");
        InterfaceCounters {
            key,
            label,
            counters: Counters { rx, tx },
        }
    }

    #[test]
    fn reports_independent_byte_rates_and_no_first_frame_rate() {
        let mut sampler = NetworkSampler::default();
        let start = Instant::now();
        let sample = |rx, tx| vec![counters(2, "隧道", 900, tx), counters(1, "以太网", rx, 400)];
        let first = sampler.update(sample(2_000, 100), start);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].name, "以太网 1");
        assert_eq!(first[1].name, "隧道 2");
        assert!(first
            .iter()
            .all(|rate| rate.rx_bps.is_none() && rate.tx_bps.is_none()));

        let second = sampler.update(sample(2_256, 700), start + Duration::from_secs(2));
        assert_eq!(second[0].id, first[0].id);
        assert_eq!(
            (second[0].rx_bps, second[0].tx_bps),
            (Some(128.0), Some(0.0))
        );
        assert_eq!(
            (second[1].rx_bps, second[1].tx_bps),
            (Some(0.0), Some(300.0))
        );
    }

    #[test]
    fn reappearance_and_counter_reset_do_not_reuse_old_rates() {
        let mut sampler = NetworkSampler::default();
        let start = Instant::now();
        let sample = |rx, tx| vec![counters(1, "网络接口", rx, tx)];
        let first = sampler.update(sample(200, 300), start);
        let reset = sampler.update(sample(4, 400), start + Duration::from_secs(1));
        assert_eq!((reset[0].rx_bps, reset[0].tx_bps), (None, Some(100.0)));
        assert!(sampler
            .update(vec![], start + Duration::from_secs(2))
            .is_empty());
        let reappeared = sampler.update(sample(500, 700), start + Duration::from_secs(3));
        assert_eq!(reappeared[0].id, first[0].id);
        assert_eq!((reappeared[0].rx_bps, reappeared[0].tx_bps), (None, None));
    }
}

// macOS keeps link-local utun interfaces for system services even without a VPN.
#[cfg(target_os = "macos")]
pub(crate) fn vpn_active() -> Option<bool> {
    let output = std::process::Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let routes = std::str::from_utf8(&output.stdout).ok()?;
    if !routes.contains("Destination") {
        return None;
    }
    // An active NetDock application TUN must not block the VPN's own retry.
    let own = crate::singbox::managed_tun_index();
    Some(routes.lines().any(|line| {
        let Some(name) = line.split_whitespace().nth(3) else {
            return false;
        };
        if !name.starts_with("utun") && !name.starts_with("ppp") {
            return false;
        }
        own == 0
            || std::ffi::CString::new(name).map_or(true, |interface| {
                (unsafe { libc::if_nametoindex(interface.as_ptr()) }) != own
            })
    }))
}
