use super::{
    background, channel, diagnostics::Event, require_idle, vault, Account, Instance, Plan, Record,
    Result, BUSY, CHANGED,
};
use std::{
    fs,
    os::unix::{fs::PermissionsExt, io::OwnedFd, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::Duration,
};

const MISSING: &str = "请检查 Homebrew 安装的 openconnect 和 etc/vpnc/vpnc-script";
const FAILED: &str = "未能启动 OpenConnect，请检查权限和安装";
static ACTIVE: AtomicBool = AtomicBool::new(false);

fn installation() -> Result<(PathBuf, PathBuf)> {
    if crate::macos::daemon::installed() || crate::macos::daemon::is_service() {
        let base = Path::new(crate::macos::daemon::BASE).join("oc");
        let exe = base.join("openconnect");
        let script = base.join("vpnc-script");
        if exe.is_file() && script.is_file() {
            return Ok((exe, script));
        }
        return Err("NetDock 常驻服务的 VPN 组件缺失，请重新安装");
    }
    for base in ["/opt/homebrew", "/usr/local"] {
        let exe = Path::new(base).join("bin/openconnect");
        let script = Path::new(base).join("etc/vpnc/vpnc-script");
        if [&exe, &script].iter().all(|p| {
            fs::metadata(p)
                .is_ok_and(|m| m.is_file() && m.len() > 0 && m.permissions().mode() & 0o111 != 0)
        }) {
            return Ok((exe, script));
        }
    }
    Err(MISSING)
}

pub(super) fn program() -> Result<PathBuf> {
    Ok(installation()?.0)
}

// Use the kernel accounting name so elevated clients are visible without argv access.
pub(super) fn observation() -> (Instance, Option<u32>) {
    let Ok(output) = Command::new("/bin/ps")
        .args(["-axo", "pid=,ucomm="])
        .output()
    else {
        return (Instance::Unknown, None);
    };
    if !output.status.success() || output.stdout.is_empty() {
        return (Instance::Unknown, None);
    }
    let mut cli = None;
    let mut gui = false;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((id, cmd)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        match cmd.trim().to_ascii_lowercase().as_str() {
            "openconnect" => {
                if cli.is_some() {
                    return (Instance::Unknown, None);
                }
                let Ok(pid) = id.parse() else {
                    return (Instance::Unknown, None);
                };
                cli = Some(pid);
            }
            "openconnect-gui" | "openconnect gui" => gui = true,
            _ => (),
        }
    }
    match (gui, cli) {
        (true, Some(_)) => (Instance::Both, None),
        (true, None) => (Instance::Gui, None),
        (false, Some(pid)) => (Instance::Cli, Some(pid)),
        _ => (Instance::Idle, None),
    }
}

pub fn instance() -> Instance {
    observation().0
}
pub(super) fn running() -> Result<bool> {
    match instance() {
        Instance::Unknown => Err("无法排除现有 OpenConnect 实例，已禁止连接"),
        state => Ok(state != Instance::Idle),
    }
}
pub(super) fn host_present() -> Result<bool> {
    Ok(ACTIVE.load(SeqCst))
}

// The desktop owns the reader threads. Its disappearance closes the supervisor socket.
pub(super) struct Parent(u64);
impl Parent {
    pub fn alive(&self) -> bool {
        channel::open().is_ok_and(|c| c.allowed(self.0))
    }
}

pub(super) fn request_launch(record: &Record, interactive: bool, id: u64) -> Result<()> {
    let bus = channel::open()?;
    let current = vault::load()?.ok_or(CHANGED)?;
    super::check_revision(Some(&current), Some(&record.revision))?;
    let interactive = interactive && !current.plan.options.remember;
    ACTIVE
        .compare_exchange(false, true, SeqCst, SeqCst)
        .map_err(|_| BUSY)?;
    bus.push(Event::Starting);
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("oc-session".into())
        .spawn(move || {
            let result = background::run(current, interactive, &Parent(id), id);
            ACTIVE.store(false, SeqCst);
            let _ = tx.send(result);
        });
    if spawned.is_err() {
        ACTIVE.store(false, SeqCst);
        return Err(FAILED);
    }
    loop {
        if bus.current() == Some(id) {
            return Ok(());
        }
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(result) => return result.and(Err(FAILED)),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(FAILED),
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

pub(super) fn payload(record: &Record) -> Result<Vec<u8>> {
    serde_json::to_vec(&(&record.plan, &record.validate_account()?.username)).map_err(|_| FAILED)
}

pub(crate) fn prepare(bytes: &[u8], streams: [UnixStream; 3]) -> Result<Command> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("VPN 后台缺少管理员权限");
    }
    let (plan, username): (Plan, String) =
        serde_json::from_slice(bytes).map_err(|_| "VPN 后台无法解析方案")?;
    let mut record = Record {
        plan,
        account: Some(Account {
            username,
            password: String::new(),
        }),
        revision: String::new(),
        automatic: false,
        maintain: false,
    };
    record.plan.options.remember = false;
    let args = record.arguments(true)?;
    let (exe, script) = installation()?;
    let mut cmd = Command::new(exe);
    cmd.current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C");
    let [input, out, err] = streams.map(|s| Stdio::from(OwnedFd::from(s)));
    cmd.arg(format!("--script={}", script.display()))
        .arg("--force-dpd=30")
        .args(args)
        .stdin(input)
        .stdout(out)
        .stderr(err);
    Ok(cmd)
}

pub(crate) fn launch(mut cmd: Command) -> Result<Child> {
    require_idle(running())?;
    cmd.spawn().map_err(|_| FAILED)
}

pub(crate) fn authorize_upgrade() -> Result<()> {
    match vault::profile() {
        Err(vault::ACCESS) => vault::authorize().map(drop),
        result => result.map(drop),
    }
}

// Read-only diagnostics use the same stored plan and IPC as a real start.
// No login request, password transmission or interface change occurs here.
pub(crate) fn diagnostics() {
    if tauri::is_dev() {
        return;
    }
    let status = match std::env::args().nth(1).as_deref() {
        Some("--netdock-vault") => vault::worker(),
        Some("--netdock-keychain-status") => vault::profile().map(drop),
        Some("--netdock-check-hosts") => (|| -> Result<()> {
            let record = vault::load()?.ok_or(super::NOT_READY)?;
            let data = payload(&record)?;
            println!(
                "OpenConnect policy={:?} remember={}",
                record.policy(),
                record.plan.options.remember
            );
            crate::macos::Host::check_authorized_hosts(&data)
        })(),
        Some("--netdock-check") => crate::singbox::check_takeover()
            .and_then(crate::codex::check_takeover)
            .map_err(|_| "请核对已保存的公司 API 和代理方案"),
        Some("--netdock-takeover" | "--prepare-netdock-oc") => Err("请从 NetDock 直接连接"),
        _ => return,
    };
    if let Err(error) = status {
        eprintln!("{error}");
        std::process::exit(1);
    }
    std::process::exit(0);
}
