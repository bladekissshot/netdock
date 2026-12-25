//! Windows integration for the optional per-user proxy and application TUN.
use super::{storage, Plan};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs, io,
    net::{Ipv4Addr, Ipv6Addr, TcpListener},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    ptr::{self, null},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::{
        WinInet::*,
        WinSock::{AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_LOCAL},
    },
    System::{Diagnostics::ToolHelp::*, Threading::*},
};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE},
    types::{FromRegValue, ToRegValue},
    RegKey,
};

// Keep WinINet distinct from clients that explicitly opt into the regular
// listener (including command-line tools launched by the Codex API profile).
pub const MANAGED_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

pub fn busy(plan: &Plan, own: Option<&Plan>) -> bool {
    if plan.tun
        && plan.system_proxy
        && !own.is_some_and(|a| a.tun && a.system_proxy && a.port == plan.port)
        && TcpListener::bind((MANAGED_IP, plan.port)).is_err()
    {
        return true;
    }
    [plan.port, plan.isp_port].into_iter().any(|p| {
        !own.is_some_and(|a| p == a.port || p == a.isp_port)
            && TcpListener::bind((Ipv4Addr::LOCALHOST, p)).is_err()
    })
}

// Look only for the migration source, never inspect linked apps or their arguments.
pub fn source() -> Option<PathBuf> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(entry.szExeFile.len());
            if String::from_utf16_lossy(&entry.szExeFile[..len]).eq_ignore_ascii_case("v2rayN.exe")
            {
                let process =
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if !process.is_null() {
                    let mut buf = vec![0; 32768];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) != 0 {
                        let file = PathBuf::from(OsString::from_wide(&buf[..size as usize]));
                        if crate::bindings::check_local_file(&file).is_ok() {
                            found = file.parent().map(Path::to_owned);
                        }
                    }
                    CloseHandle(process);
                    if found.is_some() {
                        break;
                    }
                }
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
        found
    }
}

const REG: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const ACCESS: &str = "无法读取或写入 Windows 当前用户代理";
const LEASE: &str = "system-proxy.restore.json";

#[derive(Deserialize, Serialize, PartialEq)]
struct Proxy {
    server: Option<String>,
    enabled: Option<u32>,
    bypass: Option<String>,
}
#[derive(Deserialize, Serialize)]
struct Lease {
    old: Proxy,
    applied: Proxy,
}

fn get<T: FromRegValue>(key: &RegKey, name: &str) -> Result<Option<T>, String> {
    match key.get_value(name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(ACCESS.into()),
    }
}
fn set<T: ToRegValue>(key: &RegKey, name: &str, value: &Option<T>) -> Result<(), String> {
    let result = if let Some(v) = value {
        key.set_value(name, v)
    } else {
        key.delete_value(name)
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound && value.is_none() => Ok(()),
        _ => Err(ACCESS.into()),
    }
}
fn settings() -> Result<RegKey, String> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(REG, KEY_READ | KEY_SET_VALUE)
        .map_err(|_| ACCESS.into())
}
impl Proxy {
    fn read(key: &RegKey) -> Result<Self, String> {
        Ok(Self {
            server: get(key, "ProxyServer")?,
            enabled: get(key, "ProxyEnable")?,
            bypass: get(key, "ProxyOverride")?,
        })
    }
    fn write(&self, key: &RegKey) -> Result<(), String> {
        set(key, "ProxyServer", &self.server)?;
        set(key, "ProxyOverride", &self.bypass)?;
        set(key, "ProxyEnable", &self.enabled)?;
        // Notify WinINet clients after all settings have been written.
        unsafe {
            InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
        }
        if &Self::read(key)? != self {
            return Err("Windows 代理设置已被其他程序修改".into());
        }
        Ok(())
    }
}

pub fn preflight() -> Result<(), String> {
    if source().is_some() {
        return Err("请先退出 v2rayN，或将系统代理设为「不改变系统代理」后使用独立端口".into());
    }
    let key = settings()?;
    if get::<String>(&key, "AutoConfigURL")?.is_some_and(|s| !s.is_empty()) {
        return Err(
            "检测到现有 PAC，未更改 Windows 代理。可选择「不改变系统代理」后单独运行".into(),
        );
    }
    Ok(())
}

pub fn default_bypass() -> String {
    let old = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(REG)
        .and_then(|key| key.get_value::<String, _>("ProxyOverride"))
        .unwrap_or_default();
    let mut items = vec![
        old,
        "localhost;127.*;[::1];10.*;192.168.*;<local>".to_owned(),
    ];
    for n in 16..=31 {
        items.push(format!("172.{n}.*"));
    }
    normalize_bypass(&items.join(";")).unwrap_or_else(|_| "localhost;127.*;[::1];<local>".into())
}

fn normalize_bypass(text: &str) -> Result<String, String> {
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in text
        .split([';', ',', '\n', '\r', '，', '；'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if raw.len() > 512
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "/\\?#@\"".contains(c))
            || (raw.contains(['<', '>']) && !raw.eq_ignore_ascii_case("<local>"))
        {
            return Err(
                "系统代理例外请填主机名、IP、通配符或 <local>，多项用分号或换行分隔。".into(),
            );
        }
        if seen.insert(raw.to_lowercase()) {
            entries.push(raw)
        }
    }
    let normalized = entries.join(";");
    if normalized.encode_utf16().count() > 16000 {
        return Err("系统代理例外列表过长".into());
    }
    Ok(normalized)
}

pub fn normalize(plan: &mut Plan) -> Result<(), String> {
    if plan.clear_proxy && plan.system_proxy {
        return Err("不能同时设置和清除系统代理".into());
    }
    plan.bypass = Some(match &plan.bypass {
        Some(text) => normalize_bypass(text)?,
        None => default_bypass(),
    });
    super::import::normalize_domains(plan)
}

fn proxy_values(old: &Proxy, plan: &Plan) -> Result<Proxy, String> {
    if plan.clear_proxy && !plan.system_proxy {
        return Ok(Proxy {
            server: old.server.clone(),
            enabled: Some(0),
            bypass: old.bypass.clone(),
        });
    }
    if !plan.system_proxy || plan.clear_proxy {
        return Err("无效的系统代理模式".into());
    }
    let ip = if plan.tun {
        MANAGED_IP
    } else {
        Ipv4Addr::LOCALHOST
    };
    Ok(Proxy {
        server: Some(format!("{ip}:{}", plan.port)),
        enabled: Some(1),
        bypass: Some(normalize_bypass(
            plan.bypass.as_deref().ok_or("缺少系统代理例外")?,
        )?),
    })
}

pub fn apply(root: &Path, plan: &Plan) -> Result<(), String> {
    preflight()?;
    let key = settings()?;
    let old = Proxy::read(&key)?;
    let applied = proxy_values(&old, plan)?;
    let lease = Lease { old, applied };
    let path = root.join(LEASE);
    if path.exists() {
        return Err("上次系统代理尚未恢复，请先检查 Windows 代理".into());
    }
    storage::save(&path, &lease)?;
    if let Err(err) = lease.applied.write(&key) {
        let now = Proxy::read(&key)?;
        if (now.server == lease.applied.server || now.server == lease.old.server)
            && (now.enabled == lease.applied.enabled || now.enabled == lease.old.enabled)
            && (now.bypass == lease.applied.bypass || now.bypass == lease.old.bypass)
        {
            lease.old.write(&key)?;
        }
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}
// Change a lease in place, retaining the settings from before NetDock
// took ownership. Never reclaim Windows settings edited by another app.
pub(super) fn change(root: &Path, from: &Plan, to: &Plan) -> Result<(), String> {
    let was = from.clear_proxy || from.system_proxy;
    let take = to.clear_proxy || to.system_proxy;
    if !was {
        return if take { apply(root, to) } else { Ok(()) };
    }
    if !owned(root) {
        return Err("Windows 代理已被其他程序修改，请先刷新状态".into());
    }
    if !take {
        return if restore(root)? {
            Ok(())
        } else {
            Err(ACCESS.into())
        };
    }
    preflight()?;
    let path = root.join(LEASE);
    let mut lease: Lease = storage::read(&path)?;
    let next = proxy_values(&lease.old, to)?;
    if next == lease.applied {
        return Ok(());
    }
    let key = settings()?;
    if Proxy::read(&key)? != lease.applied {
        return Err(ACCESS.into());
    }
    let prior = std::mem::replace(&mut lease.applied, next);
    storage::save(&path, &lease)?;
    if let Err(error) = lease.applied.write(&key) {
        let now = Proxy::read(&key)?;
        if (now.server == prior.server || now.server == lease.applied.server)
            && (now.enabled == prior.enabled || now.enabled == lease.applied.enabled)
            && (now.bypass == prior.bypass || now.bypass == lease.applied.bypass)
        {
            prior.write(&key)?;
        }
        lease.applied = prior;
        storage::save(&path, &lease)?;
        return Err(error);
    }
    Ok(())
}

pub fn owned(root: &Path) -> bool {
    let Ok(lease) = storage::read::<Lease>(&root.join(LEASE)) else {
        return false;
    };
    settings()
        .and_then(|key| Proxy::read(&key))
        .is_ok_and(|p| p == lease.applied)
}
// Keep the WinINet settings stable while switching desktop providers.
pub fn matches_plan(root: &Path, plan: &Plan) -> bool {
    if !plan.system_proxy && !plan.clear_proxy {
        return false;
    }
    let Ok(lease) = storage::read::<Lease>(&root.join(LEASE)) else {
        return false;
    };
    proxy_values(&lease.old, plan).is_ok_and(|next| next == lease.applied) && owned(root)
}
pub fn restore(root: &Path) -> Result<bool, String> {
    let file = root.join(LEASE);
    if !file.try_exists().map_err(|_| ACCESS)? {
        return Ok(true);
    }
    let lease: Lease = storage::read(&file)?;
    let key = settings()?;
    let ours = Proxy::read(&key)? == lease.applied;
    if ours {
        lease.old.write(&key)?;
    }
    fs::remove_file(file).map_err(|_| "无法清理 Windows 代理恢复记录")?;
    Ok(ours)
}

pub(super) struct Routes(*mut MIB_IPFORWARD_TABLE2);

impl Drop for Routes {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) }
    }
}

impl Routes {
    pub(super) fn read(family: u16) -> Option<Self> {
        let mut raw = ptr::null_mut();
        if unsafe { GetIpForwardTable2(family, &mut raw) } != 0 || raw.is_null() {
            return None;
        }
        Some(Self(raw))
    }

    pub(super) fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        // Windows owns the counted array until the table guard is dropped.
        unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*self.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*self.0).NumEntries as usize,
            )
        }
    }
}

#[derive(Default)]
pub(super) struct VpnRoutes {
    pub exclude: Vec<String>,
    // Only OpenConnect gets a bound outbound. Other VPN adapters still
    // contribute TUN exclusions, but cannot claim company traffic.
    pub office: std::collections::BTreeMap<String, Vec<String>>,
    pub split_ready: bool,
}

pub(super) fn vpn_routes(tun: bool) -> Result<VpnRoutes, String> {
    const FAILED: &str = "无法核对活动 VPN 路由，请等待网络就绪后重试";
    let table = Routes::read(AF_UNSPEC).ok_or(FAILED)?;
    let mut exclude: Vec<String> = [
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "::1/128",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut office = std::collections::BTreeMap::<String, Vec<String>>::new();
    let mut split_ready = false;
    let mut vpn = std::collections::HashMap::new();
    for row in table.rows() {
        if row.ValidLifetime == 0 || row.Loopback {
            continue;
        }
        if let std::collections::hash_map::Entry::Vacant(v) = vpn.entry(row.InterfaceIndex) {
            let mut nic = MIB_IF_ROW2 {
                InterfaceIndex: row.InterfaceIndex,
                ..Default::default()
            };
            if unsafe { GetIfEntry2(&mut nic) } != 0 {
                return Err(FAILED.into());
            }
            let desc = String::from_utf16_lossy(&nic.Description).to_ascii_lowercase();
            let name = String::from_utf16_lossy(&nic.Alias)
                .trim_end_matches('\0')
                .to_owned();
            let oc = desc.contains("openconnect");
            let active = nic.OperStatus == IfOperStatusUp
                && !name.is_empty()
                && !name.eq_ignore_ascii_case("NetDock-TUN")
                && (oc || desc.contains("wintun") || desc.contains("tap-windows"));
            v.insert(active.then_some((name, oc)));
        }
        let Some((name, oc)) = &vpn[&row.InterfaceIndex] else {
            continue;
        };
        let prefix = row.DestinationPrefix;
        let bits = prefix.PrefixLength;
        if bits < 2 {
            if !tun {
                continue;
            }
            return Err("现有 VPN 接管默认路由，不能叠加 TUN，请使用普通代理".into());
        }
        let ip = unsafe {
            match prefix.Prefix.si_family {
                AF_INET => {
                    let ip = Ipv4Addr::from(prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    if ip.is_loopback()
                        || ip.is_link_local()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                        || ip.is_unspecified()
                    {
                        continue;
                    }
                    ip.to_string()
                }
                AF_INET6 => {
                    let ip = Ipv6Addr::from(prefix.Prefix.Ipv6.sin6_addr.u.Byte);
                    if ip.is_loopback()
                        || ip.is_unicast_link_local()
                        || ip.is_multicast()
                        || ip.is_unspecified()
                    {
                        continue;
                    }
                    ip.to_string()
                }
                _ => continue,
            }
        };
        let cidr = format!("{ip}/{bits}");
        if *oc {
            split_ready |= row.Protocol != MIB_IPPROTO_LOCAL;
            office.entry(name.clone()).or_default().push(cidr.clone());
        }
        exclude.push(cidr);
    }
    exclude.sort();
    exclude.dedup();
    for routes in office.values_mut() {
        routes.sort();
        routes.dedup();
    }
    Ok(VpnRoutes {
        exclude,
        office,
        split_ready,
    })
}

pub fn probe(port: u16) -> String {
    let Ok(dir) = std::env::var("SystemRoot") else {
        return "测试工具不可用".into();
    };
    let output = Command::new(Path::new(&dir).join("System32/curl.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-q",
            "--silent",
            "--output",
            "NUL",
            "--write-out",
            "%{response_code}",
            "--max-time",
            "12",
            "--connect-timeout",
            "8",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--noproxy",
            "",
            "https://www.gstatic.com/generate_204",
        ])
        .output();
    match output {
        Ok(out) if out.status.success() && out.stdout == b"204" => "HTTPS 可达".into(),
        Ok(_) => "未收到 HTTPS 204".into(),
        Err(_) => "无法调用系统 curl".into(),
    }
}

// Do not return public IP addresses to the WebView or retain the trace response.
pub fn egress(port: u16) -> Option<std::net::IpAddr> {
    trace(port).map(|v| v.0)
}

pub fn trace(port: u16) -> Option<(std::net::IpAddr, bool)> {
    let output =
        Command::new(PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/curl.exe"))
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-q",
                "--silent",
                "--fail",
                "--max-time",
                "8",
                "--max-filesize",
                "8192",
                "--proxy",
                &format!("http://127.0.0.1:{port}"),
                "--noproxy",
                "",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ])
            .output()
            .ok()?;
    if !output.status.success() {
        #[cfg(test)]
        eprintln!(
            "Cloudflare Trace on port {port}, curl status {}",
            output.status
        );
        return None;
    }
    let body = std::str::from_utf8(&output.stdout).ok()?;
    let ip = body
        .lines()
        .find_map(|line| line.strip_prefix("ip=")?.trim().parse().ok())?;
    Some((ip, body.lines().any(|line| line.trim() == "loc=JP")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_exceptions_replace_without_editing_external_values() {
        let old = Proxy {
            server: Some("old.invalid:9".into()),
            enabled: Some(1),
            bypass: Some("old.invalid".into()),
        };
        let mut plan = Plan {
            system_proxy: true,
            bypass: Some(" localhost; *.test.invalid\nlocalhost；<local> ".into()),
            ..Default::default()
        };
        normalize(&mut plan).unwrap();
        let applied = proxy_values(&old, &plan).unwrap();
        assert_eq!(
            applied.bypass.as_deref(),
            Some("localhost;*.test.invalid;<local>")
        );
        assert_eq!(applied.server.as_deref(), Some("127.0.0.1:10808"));
        plan.tun = true;
        assert_eq!(
            proxy_values(&old, &plan).unwrap().server.as_deref(),
            Some("127.0.0.2:10808")
        );
        plan.system_proxy = false;
        plan.clear_proxy = true;
        let cleared = proxy_values(&old, &plan).unwrap();
        assert_eq!(cleared.enabled, Some(0));
        assert_eq!(cleared.bypass, old.bypass);
        assert!(normalize_bypass("https://example.invalid/path?secret").is_err());
    }
    #[test]
    fn previous_plan_loads_as_rules_with_enabled_suffix() {
        let plan:Plan=serde_json::from_str(r#"{"port":20808,"ispPort":20809,"systemProxy":false,"node":"","isp":"","acceptInsecure":false,"apps":[],"tun":false,"domains":[{"suffix":"example.invalid","target":"isp"}]}"#).unwrap();
        assert_eq!(plan.route_mode, "rule");
        assert_eq!(plan.domains[0].kind, "suffix");
        assert!(plan.domains[0].enabled);
        assert!(!plan.clear_proxy);
    }
}
