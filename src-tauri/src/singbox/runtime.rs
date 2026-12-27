//! A separate native host owns exactly one sing-box child. Only the TUN host
//! needs UAC. Closing the desktop's private pipe also requests a clean stop.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::AF_INET,
    Storage::FileSystem::FILE_SHARE_READ,
    System::{Console::*, JobObjects::*, Threading::*},
    UI::Shell::IsUserAnAdmin,
};
use zeroize::Zeroizing;

mod control;
mod host;
pub(super) mod live;
pub(super) use host::elevate;

// Official sing-box 1.13.14 windows-amd64 release. Re-pin together with
// the compiler and fixtures. 1.14+ uses a different DNS dialect.
pub(super) const EXE: &str = "db0d779948214cf761011d154c3a5da36df20394fa01a9fc798f1dc39fe9d183";
pub(super) const DLL: &str = "c7434cfa93c3041321dd19111c4de6c52b8a9531a65661ba45425d3c51ec69e2";
const CHANGED: &str =
    "sing-box 文件不匹配，请使用官方 1.13.14 Windows amd64 内核及配套 libcronet.dll";
const INVALID: &str = "配置不符合 NetDock 运行范围，请重新导入";
const FAILED: &str = "sing-box 后台启动失败，请检查权限和内核文件";
const BAD_CONFIG: &str = "sing-box 配置校验失败，请核对节点、规则和内核版本";
const PORT: &str = "未确认本次 sing-box 独占两个本地入口，请检查端口冲突";
const ADAPTER_BUSY: &str = "NetDock-TUN 仍被占用，请检查是否有其他隧道在使用该名称";
const ADAPTER_QUERY: &str = "无法读取 Windows 网卡列表，未启动 TUN";
const ADAPTER_TIMEOUT: &str = "sing-box 已监听，但 NetDock-TUN 未在规定时间内启用";
const CORE_EXIT: &str = "sing-box 内核在启动完成前退出，请检查代理端口和内核配置";
const TICK: Duration = Duration::from_millis(80);
const LIMIT: usize = 4 * 1024 * 1024;

fn pinned(path: &Path, digest: &str) -> Result<File, String> {
    crate::bindings::check_local_file(path)?;
    let mut file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|_| CHANGED)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|_| CHANGED)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let actual: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if actual != digest {
        return Err(CHANGED.into());
    }
    Ok(file)
}

fn lock_core(exe: &Path) -> Result<[File; 2], String> {
    if exe.file_name().and_then(|n| n.to_str()) != Some("sing-box.exe") {
        return Err(CHANGED.into());
    }
    Ok([
        pinned(exe, EXE)?,
        pinned(&exe.with_file_name("libcronet.dll"), DLL)?,
    ])
}

pub fn verify(exe: &Path) -> Result<(), String> {
    lock_core(exe).map(drop)
}

// Reject file output, remote rule providers and extra services in the worker.
// SRS assets remain pinned. Mutable JSON is limited to session-local predicates.
fn validate(exe: &Path, config: &Value, elevated: bool) -> Result<Vec<File>, String> {
    let root = config.as_object().ok_or(INVALID)?;
    if root.keys().any(|k| {
        !matches!(
            k.as_str(),
            "log" | "inbounds" | "outbounds" | "dns" | "route"
        )
    }) || config["log"].get("output").is_some()
    {
        return Err(INVALID.into());
    }
    let mut locks = Vec::new();
    for rule in config["route"]["rule_set"].as_array().into_iter().flatten() {
        if !elevated && rule["type"] == "inline" {
            continue;
        }
        if rule["format"] == "source" {
            live::validate(exe, rule)?;
            continue;
        }
        if rule["type"] != "local" || rule["format"] != "binary" {
            return Err(INVALID.into());
        }
        let file = Path::new(rule["path"].as_str().ok_or(INVALID)?);
        if elevated {
            let base = exe.parent().and_then(Path::parent).ok_or(INVALID)?;
            let digest = file.file_stem().and_then(|s| s.to_str()).ok_or(INVALID)?;
            if exe != base.join("core/sing-box.exe")
                || digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                || file != base.join("assets").join(format!("{digest}.srs"))
            {
                return Err(INVALID.into());
            }
            locks.push(pinned(file, &digest.to_ascii_lowercase())?);
        } else {
            crate::bindings::check_local_file(file)?;
        }
    }
    Ok(locks)
}

// Fixed loopback DNS return path. Never permit an arbitrary direct listener
// (in particular an override destination) in the elevated worker.
pub(super) fn dns_return(port: u16) -> Value {
    serde_json::json!({"type":"direct","tag":"nd-dns-return","network":"udp",
        "listen":"127.0.0.1","listen_port":port})
}

fn validate_inputs(config: &Value, tun: bool, ports: [u16; 2]) -> Result<bool, String> {
    let mut mixed = Vec::new();
    let mut tunnel = false;
    let mut managed = false;
    let mut has_dns = false;
    for inlet in config["inbounds"].as_array().ok_or(INVALID)? {
        match inlet["type"].as_str() {
            Some("direct") if tun && !has_dns => {
                let port = inlet["listen_port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or(INVALID)?;
                if port < 1024
                    || inlet != &dns_return(port)
                    || config["route"]["rules"][0]
                        != serde_json::json!({"inbound":["nd-dns-return"],"action":"hijack-dns"})
                {
                    return Err(INVALID.into());
                }
                has_dns = true;
            }
            Some("mixed") if inlet["listen"] == "127.0.0.1" => {
                mixed.push(inlet["listen_port"].as_u64().ok_or(INVALID)?);
            }
            Some("mixed")
                if !managed
                    && inlet
                        == &serde_json::json!({
                            "type":"mixed", "tag":"wininet", "listen":super::system::MANAGED_IP,
                            "listen_port":ports[0]
                        }) =>
            {
                managed = true
            }
            Some("tun")
                if !tunnel
                    && inlet["interface_name"] == "NetDock-TUN"
                    && super::valid_tun(inlet) =>
            {
                tunnel = true;
            }
            _ => return Err(INVALID.into()),
        }
    }
    if tun != tunnel
        || ports[0] == ports[1]
        || ports.contains(&0)
        || mixed.len() != 2
        || !ports.iter().all(|&p| mixed.contains(&u64::from(p)))
    {
        return Err(INVALID.into());
    }
    Ok(managed)
}

// Job handles are private to the worker. A hard worker crash cannot leave
// sing-box running. Normal shutdown first delivers Ctrl+C to its isolated console.
struct Core {
    control: Option<control::Controller>,
    child: Child,
    _job: OwnedHandle,
    _files: [File; 2],
    _assets: Vec<File>,
}

impl Core {
    fn spawn(exe: &Path, config: &Value, checking: bool, elevated: bool) -> Result<Self, String> {
        let files = lock_core(exe)?;
        let assets = validate(exe, config, elevated)?;
        let mut config = config.clone();
        let control = control::Controller::prepare(&mut config)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&config).map_err(|_| INVALID)?);
        if bytes.len() > LIMIT {
            return Err(INVALID.into());
        }
        let job = unsafe {
            let raw = CreateJobObjectW(null(), null());
            if raw.is_null() {
                return Err(FAILED.into());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(FAILED.into());
            }
            job
        };
        let mut child = Command::new(exe)
            .args([
                if checking { "check" } else { "run" },
                "-c",
                "stdin",
                "--disable-color",
            ])
            .current_dir(exe.parent().ok_or(CHANGED)?)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            // Core diagnostics can contain host names, paths and credentials.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| FAILED)?;
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
            // EOF before configuration delivery leaves nothing to run.
            drop(child.stdin.take());
            let _ = child.wait();
            return Err(FAILED.into());
        }
        let mut core = Self {
            control,
            child,
            _job: job,
            _files: files,
            _assets: assets,
        };
        core.child
            .stdin
            .take()
            .ok_or(FAILED)?
            .write_all(&bytes)
            .map_err(|_| BAD_CONFIG)?;
        Ok(core)
    }

    fn stop(&mut self) {
        // Executed only inside a windowless host. Never signal a shared
        // console, a process selected by name, or an external proxy.
        let child = &mut self.child;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sent = false;
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            unsafe {
                if !sent && AttachConsole(child.id()) != 0 {
                    let mut members = [0; 3];
                    sent = GetConsoleProcessList(members.as_mut_ptr(), 3) == 2
                        && members.contains(&child.id())
                        && members.contains(&std::process::id())
                        && SetConsoleCtrlHandler(None, 1) != 0
                        && GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) != 0;
                    FreeConsole();
                }
            }
            thread::sleep(TICK);
        }
    }
}

// Use a direct UDP listener rather than a SOCKS association: the latter
// reports the TCP control port instead of the UDP peer's process identity.
#[cfg(test)]
pub(super) fn test_udp_relay(exe: &Path, guard: Value) -> Result<(), String> {
    use serde_json::json;
    use std::net::{Ipv6Addr, UdpSocket};
    let host = Ipv6Addr::LOCALHOST;
    let bind = || UdpSocket::bind((host, 0)).unwrap();
    let port = |s: &UdpSocket| s.local_addr().unwrap().port();
    let sink = bind();
    sink.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    // A -> B -> sink is deliberately finite. Only A -> B originates from
    // the running sing-box binary. A client can always reach B directly.
    for guarded in [false, true] {
        let (a, b) = (bind(), bind());
        let (relay, tun) = (port(&a), port(&b));
        let mut cfg = json!({
            "inbounds":[
                {"type":"direct","network":"udp","tag":"relay","listen":host,"listen_port":relay,
                    "override_address":host,"override_port":tun},
                {"type":"direct","network":"udp","tag":"app-tun","listen":host,"listen_port":tun,
                    "override_address":host,"override_port":port(&sink)}
            ],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"find_process":true,"rules":[{"inbound":["relay","app-tun"],"outbound":"direct"}]}
        });
        if guarded {
            cfg["route"]["rules"]
                .as_array_mut()
                .unwrap()
                .insert(0, guard.clone());
        }
        check(exe, &cfg)?;
        drop((a, b));
        let mut core = Core::spawn(exe, &cfg, false, false)?;
        let probe = |target: u16, marker: u8| {
            let src = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
            src.send_to(&[marker], (host, target)).unwrap();
            let mut buf = [0; 8];
            match sink.recv(&mut buf) {
                Ok(1) => {
                    assert_eq!(buf[0], marker);
                    true
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    false
                }
                reply => panic!("unexpected UDP response: {reply:?}"),
            }
        };
        assert!(
            (0..5).any(|_| probe(tun, 1)),
            "local UDP listener unavailable"
        );
        assert_eq!(
            probe(relay, 2),
            !guarded,
            "only the managed second pass must be dropped"
        );
        assert!(probe(tun, 3), "ordinary application was affected");
        core.child.kill().unwrap();
        core.child.wait().unwrap();
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn test_dns_core(exe: &Path, config: &Value) -> Result<impl Sized, String> {
    assert!(config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["listen"] == "127.0.0.1" && i["type"] == "direct" && i["network"] == "udp"));
    Core::spawn(exe, config, false, false)
}

pub fn check(exe: &Path, config: &Value) -> Result<(), String> {
    let mut core = Core::spawn(exe, config, true, false)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = core.child.try_wait().map_err(|_| FAILED)? {
            return if status.success() {
                Ok(())
            } else {
                Err(BAD_CONFIG.into())
            };
        }
        if Instant::now() >= deadline {
            return Err("sing-box 配置校验超时".into());
        }
        thread::sleep(TICK);
    }
}

fn listening(pid: u32, ports: [u16; 2], managed: bool) -> bool {
    owns_listeners(pid, &ports, managed)
}

fn owns_listeners(pid: u32, ports: &[u16], managed: bool) -> bool {
    // The Windows TCP table is a DWORD count followed by DWORD-aligned rows.
    let mut table = vec![0u32; 2048];
    for _ in 0..3 {
        let mut size = (table.len() * 4) as u32;
        let result = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER && size <= 16 * 1024 * 1024 {
            table.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
        if result != 0 || table[0] as usize > (table.len() - 1) * 4 / row_size {
            return false;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(
                table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),
                table[0] as usize,
            )
        };
        let owns = |addr: [u8; 4], port: u16| {
            rows.iter().any(|row| {
                row.dwOwningPid == pid
                    && row.dwLocalAddr.to_ne_bytes() == addr
                    && u16::from_be(row.dwLocalPort as u16) == port
            })
        };
        return ports.iter().all(|&port| owns([127, 0, 0, 1], port))
            && (!managed || owns(super::system::MANAGED_IP.octets(), ports[0]));
    }
    false
}

// A short-lived, non-elevated core for one batch. Only generated loopback
// listeners are used. Dropping its private job releases them on every exit.
pub(super) fn probe_lines(
    exe: &Path,
    outbounds: Vec<Value>,
    targets: &[String],
    sample: fn(u16) -> Option<u64>,
) -> Result<Vec<Option<u64>>, String> {
    use serde_json::json;
    use std::{net::TcpListener, sync::Mutex};
    static BATCH: Mutex<()> = Mutex::new(());
    let _guard = BATCH
        .try_lock()
        .map_err(|_| "上一次线路测试尚未结束，请稍后重试")?;
    let mut reserved = Vec::new();
    let mut ports = Vec::new();
    let mut inbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, target) in targets.iter().enumerate() {
        let socket = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| FAILED)?;
        let port = socket.local_addr().map_err(|_| FAILED)?.port();
        reserved.push(socket);
        ports.push(port);
        let tag = format!("sample-{i}");
        inbounds.push(json!({"type":"mixed","tag":tag,"listen":"127.0.0.1","listen_port":port}));
        rules.push(json!({"inbound":[tag],"outbound":target}));
    }
    let cfg = json!({
        "log":{"disabled":true},"inbounds":inbounds,"outbounds":outbounds,
        "dns":{"servers":[{"type":"local","tag":"local"}]},
        "route":{"default_domain_resolver":"local","auto_detect_interface":true,"rules":rules}
    });
    drop(reserved);
    let mut core = Core::spawn(exe, &cfg, false, false)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !owns_listeners(core.child.id(), &ports, false) {
        if core.child.try_wait().map_err(|_| FAILED)?.is_some() {
            return Err(CORE_EXIT.into());
        }
        if Instant::now() >= deadline {
            return Err("测试端口启动超时，请重试".into());
        }
        thread::sleep(TICK);
    }
    let results = thread::scope(|scope| {
        let tasks: Vec<_> = ports
            .into_iter()
            .map(|port| scope.spawn(move || sample(port)))
            .collect();
        tasks
            .into_iter()
            .map(|t| t.join().unwrap_or(None))
            .collect()
    });
    Ok(results)
}

// Read alias and status from the same snapshot. During Wintun teardown the
// alias can still resolve to a LUID whose interface no longer exists.
fn adapter_in(rows: &[MIB_IF_ROW2]) -> Option<bool> {
    rows.iter()
        .find(|row| {
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            len == "NetDock-TUN".len()
                && String::from_utf16_lossy(&row.Alias[..len]).eq_ignore_ascii_case("NetDock-TUN")
        })
        .map(|row| row.OperStatus == IfOperStatusUp)
}

fn adapter() -> Result<Option<bool>, &'static str> {
    let table = crate::network::Table::read().ok_or(ADAPTER_QUERY)?;
    Ok(adapter_in(table.rows()))
}

pub(super) fn tun_up() -> bool {
    adapter() == Ok(Some(true))
}

// The old host exiting does not synchronize Windows interface removal.
// Wait before requesting elevation, including on rollback and auto-connect.
// Never delete a device or assume a down interface belongs to our process.
fn wait_for_release(
    mut read: impl FnMut() -> Result<Option<bool>, &'static str>,
    timeout: Duration,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    loop {
        match read() {
            Ok(None) => return Ok(()),
            state if Instant::now() >= deadline => return Err(state.err().unwrap_or(ADAPTER_BUSY)),
            _ => thread::sleep(TICK),
        }
    }
}

pub struct Running {
    control: Option<control::Controller>,
    process: OwnedHandle,
    channel: Option<File>,
}

impl Running {
    pub(super) fn select(&mut self, group: &str, next: &str) -> Result<(), String> {
        if !self.alive() {
            return Err(CORE_EXIT.into());
        }
        self.control
            .as_ref()
            .ok_or("当前内核未加载可切换线路")?
            .select(group, next)
    }

    pub fn alive(&mut self) -> bool {
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    pub fn stop(&mut self) -> Result<(), String> {
        drop(self.channel.take());
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 15_000) } != WAIT_OBJECT_0 {
            return Err("尚未确认 sing-box 后台退出，请重试".into());
        }
        Ok(())
    }
}

pub fn start(exe: &Path, config: &Value, tun: bool, ports: [u16; 2]) -> Result<Running, String> {
    validate_inputs(config, tun, ports)?;
    if tun {
        wait_for_release(adapter, Duration::from_secs(5))?;
    }
    host::launch(exe, config, tun, ports)
}

pub fn worker() {
    if let Some(id) = host::argument() {
        if tauri::is_dev() {
            std::process::exit(1);
        }
        host::serve(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Value {
        json!({
            "inbounds": [
                { "type": "mixed", "listen": "127.0.0.1", "listen_port": 12345 },
                { "type": "mixed", "listen": "127.0.0.1", "listen_port": 12346 }
            ]
        })
    }

    #[test]
    fn restart_waits_through_tun_removal_and_ignores_other_interfaces() {
        let nic = |name: &str, status| {
            let mut row = MIB_IF_ROW2 {
                OperStatus: status,
                ..Default::default()
            };
            for (unit, c) in row.Alias.iter_mut().zip(name.encode_utf16()) {
                *unit = c;
            }
            row
        };
        let up = nic("NetDock-TUN", IfOperStatusUp);
        let down = nic(
            "netdock-tun",
            windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusDown,
        );
        let other = nic("NetDock-TUN 2", IfOperStatusUp);
        assert_eq!(adapter_in(&[up]), Some(true));
        assert_eq!(adapter_in(&[down]), Some(false));
        assert_eq!(adapter_in(&[other]), None);

        let mut samples = [
            Ok(adapter_in(&[up])),
            Err(ADAPTER_QUERY),
            Ok(adapter_in(&[down])),
            Ok(adapter_in(&[other])),
        ]
        .into_iter();
        assert_eq!(
            wait_for_release(|| samples.next().unwrap(), Duration::from_secs(3)),
            Ok(())
        );
        assert_eq!(samples.len(), 0);
    }

    #[test]
    fn startup_and_rollback_reject_persistent_conflicts_and_unknown_state() {
        for up in [false, true] {
            assert_eq!(
                wait_for_release(|| Ok(Some(up)), Duration::ZERO),
                Err(ADAPTER_BUSY)
            );
        }
        assert_eq!(
            wait_for_release(|| Err(ADAPTER_QUERY), Duration::ZERO),
            Err(ADAPTER_QUERY)
        );
        assert_eq!(wait_for_release(|| Ok(None), Duration::ZERO), Ok(()));
    }

    #[test]
    #[ignore = "read-only check against an already running NetDock TUN"]
    fn local_running_tun_is_protected() {
        assert!(tun_up());
        assert_eq!(wait_for_release(adapter, Duration::ZERO), Err(ADAPTER_BUSY));
    }

    #[test]
    fn dns_return_only_accepts_the_fixed_tun_loopback_listener() {
        let mut c = config();
        c["inbounds"].as_array_mut().unwrap().extend([
            json!({"type":"tun","interface_name":"NetDock-TUN","auto_route":true,"strict_route":false}),
            dns_return(50808),
        ]);
        c["route"] = json!({"rules":[{"inbound":["nd-dns-return"],"action":"hijack-dns"}]});
        let validate = |cfg: &Value| validate_inputs(cfg, true, [12345, 12346]);
        assert!(validate(&c).is_ok());
        for bad in [
            json!({"listen":"0.0.0.0"}),
            json!({"override_address":"example.org"}),
            json!({"listen_port":53}),
            json!({"network":"tcp"}),
        ] {
            let mut changed = c.clone();
            changed["inbounds"][3]
                .as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            assert!(validate(&changed).is_err());
        }
        c["route"]["rules"][0]["action"] = json!("route");
        assert!(validate(&c).is_err());
    }

    #[test]
    fn rejects_unmanaged_inputs_and_outputs() {
        let mut c = config();
        assert!(validate_inputs(&c, false, [12345, 12346]).is_ok());
        assert!(validate_inputs(&c, false, [12345, 12345]).is_err());
        assert!(validate_inputs(&c, true, [12345, 12346]).is_err());
        c["inbounds"][0]["listen"] = json!("0.0.0.0");
        assert!(validate_inputs(&c, false, [12345, 12346]).is_err());
        c["log"] = json!({"output":"unwanted.log"});
        assert!(validate(Path::new("invalid"), &c, true).is_err());
    }

    #[test]
    fn large_private_frame_reaches_isolated_host_and_untrusted_exe_is_rejected() {
        let mut c = config();
        c["padding"] = Value::String("x".repeat(256 * 1024));
        let result = start(Path::new("not-sing-box.exe"), &c, false, [12345, 12346]);
        assert_eq!(result.err().as_deref(), Some(CHANGED));
    }

    #[test]
    #[ignore = "pinned local core with mock loopback selectors only"]
    fn local_switch_selectors() -> Result<(), String> {
        use super::super::import::pool::{isp_selector, ISP_CHAIN};
        use std::net::{TcpListener, TcpStream};
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").unwrap());
        let bind = || TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let (a, b, x, y) = (bind(), bind(), bind(), bind());
        let port = |l: &TcpListener| l.local_addr().unwrap().port();
        let ports = [port(&a), port(&b)];
        let group = |tag: &str| json!({"tag":tag,"type":"selector","default":"x","outbounds":["x","y"],"interrupt_exist_connections":false});
        let config = json!({"inbounds":[
            {"type":"mixed","tag":"normal","listen":"127.0.0.1","listen_port":ports[0]},
            {"type":"mixed","tag":"fixed","listen":"127.0.0.1","listen_port":ports[1]}],
            "outbounds":[group("proxy"),group(ISP_CHAIN),isp_selector(false),{"type":"selector","tag":"nd-provider","outbounds":["proxy","isp"],"default":"proxy"},
                {"type":"http","tag":"x","server":"127.0.0.1","server_port":port(&x)},
                {"type":"http","tag":"y","server":"127.0.0.1","server_port":port(&y)}],
            "route":{"rules":[{"inbound":["fixed"],"outbound":"isp"},
                {"domain":["site.invalid"],"outbound":"isp"},
                {"domain":["app.invalid"],"outbound":"nd-provider"}],"final":"proxy"}});
        drop((a, b));
        let mut run = start(&super::super::storage::exe(&dir), &config, false, ports)?;
        for item in [&x, &y] {
            item.set_nonblocking(true).unwrap();
        }
        let connect = |port: u16, host: &str, expected: &TcpListener| {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                stream,
                "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
            )
            .unwrap();
            let until = Instant::now() + Duration::from_secs(3);
            loop {
                if let Ok((peer, _)) = expected.accept() {
                    return (stream, peer);
                }
                assert!(Instant::now() < until, "wrong selector");
                thread::sleep(TICK);
            }
        };
        let probe = |port, expected: &TcpListener| connect(port, "example.invalid", expected);
        let (mut client, mut upstream) = probe(ports[0], &x);
        upstream.set_nonblocking(false).unwrap();
        upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        run.select("proxy", "y")?;
        probe(ports[0], &y);
        probe(ports[1], &x);
        run.select("nd-provider", "isp")?;
        for (target, expected) in [(ISP_CHAIN, &x), ("proxy", &y), (ISP_CHAIN, &x)] {
            run.select("isp", target)?;
            probe(ports[1], expected);
            connect(ports[0], "site.invalid", expected);
            connect(ports[0], "app.invalid", expected);
            probe(ports[0], &y);
        }
        run.select("nd-provider", "proxy")?;
        run.select(ISP_CHAIN, "y")?;
        probe(ports[1], &y);
        assert!(run.select("proxy", "missing").is_err());
        probe(ports[0], &y);
        run.select("proxy", "x")?;
        probe(ports[0], &x);
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        upstream.write_all(b"still-alive").unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"still-alive") {
            let mut byte = [0u8];
            client.read_exact(&mut byte).unwrap();
            buf.push(byte[0]);
        }
        run.stop()
    }

    #[test]
    fn verifies_both_loopback_ports_and_owner_pid() {
        use std::net::TcpListener;
        let one = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let two = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ports = [
            one.local_addr().unwrap().port(),
            two.local_addr().unwrap().port(),
        ];
        assert!(listening(std::process::id(), ports, false));
        assert!(!listening(std::process::id(), ports, true));
        let managed = TcpListener::bind((super::super::system::MANAGED_IP, ports[0])).unwrap();
        assert!(listening(std::process::id(), ports, true));
        drop(managed);
        assert!(!listening(u32::MAX, ports, false));
        drop(one);
        assert!(!listening(std::process::id(), ports, false));
    }
}
