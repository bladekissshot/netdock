use super::{storage, Plan};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[path = "networking.rs"]
mod networking;
pub use networking::*;

const LEASE: &str = "system-proxy.restore.json";
const ACCESS: &str = "无法访问当前 Wi-Fi 或以太网的代理设置，请检查网络服务与系统授权";

pub fn source() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    ["Library/Application Support/v2rayN", ".local/share/v2rayN"]
        .into_iter()
        .map(|p| home.join(p))
        .find(|p| p.join("guiConfigs/guiNDB.db").is_file())
}

pub fn default_bypass() -> String {
    let mut entries = vec!["localhost;127.0.0.1;::1;*.local;<local>;10.*;192.168.*".to_owned()];
    for n in 16..=31 {
        entries.push(format!("172.{n}.*"));
    }
    if let Ok(active) = current() {
        if let Some(existing) = active["settings"]["ExceptionsList"].as_array() {
            entries.extend(existing.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    }
    entries.join(";")
}

fn proxy(request: Value) -> Result<Value, String> {
    if request.get("desired").is_some() {
        if let Some(response) = crate::macos::daemon::write_proxy(&request)? {
            return Ok(response);
        }
    }
    native_proxy(request)
}

pub(crate) fn native_proxy(request: Value) -> Result<Value, String> {
    unsafe extern "C" {
        fn nd_proxy(input: *const c_char) -> *mut c_char;
    }
    let data = CString::new(request.to_string()).map_err(|_| ACCESS)?;
    // nd_proxy returns one owned, NUL-terminated JSON string or null on error.
    unsafe {
        let result = nd_proxy(data.as_ptr());
        if result.is_null() {
            return Err(ACCESS.into());
        }
        let value = serde_json::from_slice(CStr::from_ptr(result).to_bytes());
        libc::free(result.cast());
        value.map_err(|_| ACCESS.into())
    }
}

pub(super) fn service_name(id: Option<&str>) -> Result<(String, String), String> {
    let info = native_proxy(id.map_or_else(|| json!({}), |id| json!({"service":id})))?;
    let name = info["name"]
        .as_str()
        .filter(|n| !n.is_empty() && !n.starts_with('-'))
        .ok_or(ACCESS)?;
    Ok((
        info["service"].as_str().ok_or(ACCESS)?.to_owned(),
        name.to_owned(),
    ))
}

fn current() -> Result<Value, String> {
    let before = proxy(json!({}))?;
    let settings = &before["settings"];
    if ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
        .iter()
        .any(|key| settings[*key] == 1 || settings[*key] == true)
    {
        return Err("检测到自动代理或 PAC，请选择「不改变系统代理」".into());
    }
    Ok(before)
}

pub fn preflight() -> Result<(), String> {
    current().map(|_| ())
}

pub fn apply(root: &Path, plan: &Plan) -> Result<(), String> {
    let path = root.join(LEASE);
    if path.try_exists().map_err(|_| ACCESS)? {
        return Err("请先恢复上次的系统代理设置".into());
    }
    let before = current()?;
    let after = proxy_values(&before["settings"], plan);
    let lease = json!({"service":before["service"],"expected":after,"desired":before["settings"]});
    storage::save(&path, &lease)?;
    let change = json!({"service":before["service"],"expected":before["settings"],"desired":after});
    if proxy(change)?["changed"] == true {
        fs::remove_file(path).map_err(|_| ACCESS)?;
        return Err("系统代理设置已在外部修改".into());
    }
    Ok(())
}

fn proxy_values(original: &Value, plan: &Plan) -> Value {
    let mut after = original.clone();
    for protocol in ["HTTP", "HTTPS", "SOCKS"] {
        let enabled = plan.system_proxy && protocol != "SOCKS";
        after[format!("{protocol}Enable")] = json!(i32::from(enabled));
        if enabled {
            after[format!("{protocol}Proxy")] = json!("127.0.0.1");
            after[format!("{protocol}Port")] = json!(plan.port);
        }
    }
    if plan.system_proxy {
        let bypass = plan.bypass.as_deref().unwrap_or_default();
        let mut exceptions = Vec::new();
        let mut local = false;
        for item in bypass.split(';').filter(|item| !item.is_empty()) {
            if item.eq_ignore_ascii_case("<local>") {
                local = true;
            } else {
                exceptions.push(item);
            }
        }
        after["ExceptionsList"] = json!(exceptions);
        after["ExcludeSimpleHostnames"] = json!(i32::from(local));
    }
    after
}

pub fn matches_plan(root: &Path, plan: &Plan) -> bool {
    if !(plan.system_proxy || plan.clear_proxy) {
        return false;
    }
    let Ok(lease) = storage::read::<Value>(&root.join(LEASE)) else {
        return false;
    };
    lease["desired"].is_object()
        && lease["expected"] == proxy_values(&lease["desired"], plan)
        && current().is_ok_and(|now| {
            now["service"] == lease["service"] && now["settings"] == lease["expected"]
        })
}

pub fn change(root: &Path, from: &Plan, to: &Plan) -> Result<(), String> {
    let take = to.system_proxy || to.clear_proxy;
    if !from.system_proxy && !from.clear_proxy {
        return if take { apply(root, to) } else { Ok(()) };
    }
    if !matches_plan(root, from) {
        return Err("当前网络服务或代理设置已改变，请核对系统代理".into());
    }
    if !take {
        return if restore(root)? {
            Ok(())
        } else {
            Err(ACCESS.into())
        };
    }

    // Keep the original service and restore point across live edits. Record
    // both owned snapshots so a crash on either side of the OS write recovers.
    let path = root.join(LEASE);
    let mut lease: Value = storage::read(&path)?;
    let next = proxy_values(&lease["desired"], to);
    if next == lease["expected"] {
        return Ok(());
    }
    let prior = lease["expected"].clone();
    lease["pending"] = next.clone();
    storage::save(&path, &lease)?;
    let update = json!({"service":lease["service"],"expected":prior,"desired":next});
    let result = proxy(update);
    if result.as_ref().is_ok_and(|r| r["changed"] == true) {
        return Err("系统代理设置已在外部修改".into());
    }
    if let Err(error) = result {
        if proxy(json!({"service":lease["service"]}))?["settings"] == next {
            let undo = json!({"service":lease["service"],"expected":next,"desired":prior});
            proxy(undo)?;
        }
        return Err(error);
    }
    lease["expected"] = next;
    lease.as_object_mut().unwrap().remove("pending");
    if let Err(error) = storage::save(&path, &lease) {
        let undo = json!({"service":lease["service"],"expected":lease["expected"],"desired":prior});
        proxy(undo)?;
        return Err(error);
    }
    Ok(())
}

pub fn owned(root: &Path) -> bool {
    let Ok(lease) = storage::read::<Value>(&root.join(LEASE)) else {
        return false;
    };
    proxy(json!({"service":lease["service"]})).is_ok_and(|r| r["settings"] == lease["expected"])
}

pub fn restore(root: &Path) -> Result<bool, String> {
    let path = root.join(LEASE);
    if !path.try_exists().map_err(|_| ACCESS)? {
        return Ok(true);
    }
    let mut lease: Value = storage::read(&path)?;
    if !lease["service"].is_string()
        || !lease["expected"].is_object()
        || !lease["desired"].is_object()
    {
        return Err("代理恢复记录无效".into());
    }
    let before = proxy(json!({"service":lease["service"]}))?;
    if let Some(pending) = lease.as_object_mut().ok_or(ACCESS)?.remove("pending") {
        if pending.is_object() && pending == before["settings"] {
            lease["expected"] = pending;
        }
    }
    let clean = if before["settings"] == lease["desired"] {
        true
    } else if before["settings"] != lease["expected"] {
        false
    } else {
        proxy(lease)?["changed"] != true
    };
    fs::remove_file(path).map_err(|_| ACCESS)?;
    Ok(clean)
}

pub(crate) fn route_table(family: &str) -> Result<String, &'static str> {
    const ERROR: &str = "无法读取系统路由表";
    let output = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", family])
        .env("LC_ALL", "C")
        .output()
        .map_err(|_| ERROR)?;
    let text = String::from_utf8(output.stdout).map_err(|_| ERROR)?;
    if !output.status.success() || !text.contains("Destination") {
        return Err(ERROR);
    }
    Ok(text)
}

// Darwin abbreviates IPv4 networks (10/8, 192.168.1). Preserve routes already
// assigned to a VPN, including public corporate ranges, before auto_route.
#[derive(Default)]
pub(super) struct VpnRoutes {
    pub exclude: Vec<String>,
    pub office: std::collections::BTreeMap<String, Vec<String>>,
    pub split_ready: bool,
}

// The installed v1 helper always excludes RFC1918. The mixed stack needs
// its synthetic TCP peer inside an auto-routed range even with that helper.
pub(super) const TUN_ADDR: &str = "198.18.254.1";
pub(super) const TUN_PEER: &str = "198.18.254.2";

pub(crate) fn managed_tun_index() -> u32 {
    unsafe extern "C" {
        fn nd_tun_index(address: *const c_char) -> u32;
    }
    let address = CString::new(TUN_ADDR).unwrap();
    unsafe { nd_tun_index(address.as_ptr()) }
}

pub(super) fn vpn_routes(tun: bool) -> Result<VpnRoutes, String> {
    const ERROR: &str = "无法安全识别现有 VPN 路由，请关闭应用 TUN 后重试";
    let mut exclude = vec![
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
        "fc00::/7".into(),
    ];
    let managed = managed_tun_index();
    // A read-only validation may run while the previous release still owns utun.
    unsafe extern "C" {
        fn nd_tun_index(address: *const c_char) -> u32;
    }
    let legacy = unsafe { nd_tun_index(c"172.30.254.1".as_ptr()) };
    let mut vpn = VpnRoutes::default();
    for family in ["inet", "inet6"] {
        let text = route_table(family)?;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let Some(dest) = fields.next() else { continue };
            let Some(interface) = fields.nth(2) else {
                continue;
            };
            if !interface.starts_with("utun") && !interface.starts_with("ppp") {
                continue;
            }
            if managed != 0 || legacy != 0 {
                let name = CString::new(interface).map_err(|_| ERROR)?;
                let i = unsafe { libc::if_nametoindex(name.as_ptr()) };
                if i != 0 && (i == managed || i == legacy) {
                    continue;
                }
            }
            if dest == "default" {
                if tun && family == "inet" {
                    return Err(ERROR.into());
                }
                continue;
            }
            if dest.contains('%') || dest.starts_with("fe80:") || dest.starts_with("ff") {
                continue;
            }
            let (host, prefix) = dest
                .split_once('/')
                .map_or((dest, None), |(h, p)| (h, Some(p)));
            let cidr = if family == "inet" {
                let mut parts: Vec<_> = host.split('.').collect();
                let bits = parts.len() * 8;
                parts.resize(4, "0");
                let address = parts
                    .join(".")
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| ERROR)?;
                format!(
                    "{address}/{}",
                    prefix.map_or(Ok(bits), str::parse).map_err(|_| ERROR)?
                )
            } else {
                let address = host.parse::<std::net::Ipv6Addr>().map_err(|_| ERROR)?;
                format!("{address}/{}", prefix.unwrap_or("128"))
            };
            let net: ipnet::IpNet = cidr.parse().map_err(|_| ERROR)?;
            // Never promote a default or split-default VPN to an office rule.
            if net.prefix_len() <= 1 {
                if tun && family == "inet" {
                    return Err(ERROR.into());
                }
                continue;
            }
            let cidr = net.trunc().to_string();
            vpn.office
                .entry(interface.to_owned())
                .or_default()
                .push(cidr.clone());
            exclude.push(cidr);
        }
    }
    exclude.sort();
    exclude.dedup();
    vpn.split_ready = !vpn.office.is_empty();
    if tun
        && exclude
            .iter()
            .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
            .any(|n| {
                n.contains(&TUN_PEER.parse::<std::net::IpAddr>().unwrap())
                    || n.contains(&TUN_ADDR.parse::<std::net::IpAddr>().unwrap())
            })
    {
        return Err("VPN 路由与应用 TUN 地址冲突".into());
    }
    vpn.exclude = exclude;
    Ok(vpn)
}

#[derive(Default)]
pub(super) struct ListenerHealth {
    last: Option<std::time::Instant>,
    missed: bool,
}

impl ListenerHealth {
    pub(super) fn failed(&mut self, plan: &Plan, now: std::time::Instant) -> bool {
        use std::{
            io::{Read, Write},
            net::{Ipv4Addr, TcpStream},
            time::Duration,
        };
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(15))
        {
            return false;
        }
        self.last = Some(now);
        let ping = |port| -> std::io::Result<bool> {
            let limit = Duration::from_millis(500);
            let mut tcp = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), limit)?;
            tcp.set_read_timeout(Some(limit))?;
            tcp.set_write_timeout(Some(limit))?;
            tcp.write_all(&[5, 1, 0])?;
            let mut response = [0; 2];
            tcp.read_exact(&mut response)?;
            Ok(response == [5, 0])
        };
        let missed = (plan.tun && !super::mac_dns::healthy())
            || ![plan.port, plan.isp_port]
                .into_iter()
                .all(|port| ping(port).unwrap_or(false));
        let failed = missed && self.missed;
        self.missed = missed && !failed;
        failed
    }
}
