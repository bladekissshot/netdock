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

mod host;

// Official sing-box 1.13.14 windows-amd64 release. Re-pin together with
// the compiler and fixtures. 1.14+ uses a different DNS dialect.
const EXE: &str = "db0d779948214cf761011d154c3a5da36df20394fa01a9fc798f1dc39fe9d183";
const DLL: &str = "c7434cfa93c3041321dd19111c4de6c52b8a9531a65661ba45425d3c51ec69e2";
const CHANGED: &str =
    "sing-box 文件不匹配，请使用官方 1.13.14 Windows amd64 内核及配套 libcronet.dll";
const INVALID: &str = "配置不符合 NetDock 运行范围，请重新导入";
const FAILED: &str = "sing-box 后台启动失败，请检查权限和内核文件";
const BAD_CONFIG: &str = "sing-box 配置校验失败，请核对节点、规则和内核版本";
const PORT: &str = "未确认本次 sing-box 独占两个本地入口，请检查端口冲突";
const ADAPTER: &str = "NetDock-TUN 已存在或未能启用，请检查已有隧道和 Windows 权限";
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
// Only pre-verified local SRS assets can be read as elevated rule sets.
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

fn validate_inputs(config: &Value, tun: bool, ports: [u16; 2]) -> Result<(), String> {
    let mut mixed = Vec::new();
    let mut tunnel = false;
    for inlet in config["inbounds"].as_array().ok_or(INVALID)? {
        match inlet["type"].as_str() {
            Some("mixed") if inlet["listen"] == "127.0.0.1" => {
                mixed.push(inlet["listen_port"].as_u64().ok_or(INVALID)?);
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
    Ok(())
}

// Job handles are private to the worker. A hard worker crash cannot leave
// sing-box running. Normal shutdown first delivers Ctrl+C to its isolated console.
struct Core {
    child: Child,
    _job: OwnedHandle,
    _files: [File; 2],
    _assets: Vec<File>,
}

impl Core {
    fn spawn(exe: &Path, config: &Value, checking: bool, elevated: bool) -> Result<Self, String> {
        let files = lock_core(exe)?;
        let assets = validate(exe, config, elevated)?;
        let bytes = Zeroizing::new(serde_json::to_vec(config).map_err(|_| INVALID)?);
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

fn listening(pid: u32, ports: [u16; 2]) -> bool {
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
        return ports.iter().all(|port| {
            rows.iter().any(|row| {
                row.dwOwningPid == pid
                    && row.dwLocalAddr.to_ne_bytes() == [127, 0, 0, 1]
                    && u16::from_be(row.dwLocalPort as u16) == *port
            })
        });
    }
    false
}

pub(super) fn adapter() -> Option<bool> {
    unsafe {
        let mut row = MIB_IF_ROW2::default();
        if ConvertInterfaceAliasToLuid(windows_sys::core::w!("NetDock-TUN"), &mut row.InterfaceLuid)
            != 0
        {
            return None;
        }
        Some(GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp)
    }
}

pub struct Running {
    process: OwnedHandle,
    channel: Option<File>,
}

impl Running {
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
    if tun && adapter().is_some() {
        return Err(ADAPTER.into());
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
    fn verifies_both_loopback_ports_and_owner_pid() {
        use std::net::TcpListener;
        let one = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let two = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ports = [
            one.local_addr().unwrap().port(),
            two.local_addr().unwrap().port(),
        ];
        assert!(listening(std::process::id(), ports));
        assert!(!listening(u32::MAX, ports));
        drop(one);
        assert!(!listening(std::process::id(), ports));
    }
}
