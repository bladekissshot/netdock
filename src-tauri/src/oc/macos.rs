use super::{
    background, channel, diagnostics::Event, require_idle, vault, Account, Instance, Plan, Record,
    Result, BUSY, CHANGED,
};
use sha2::{Digest, Sha256};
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

pub(super) fn fingerprint() -> Result<[u8; 32]> {
    let (exe, script) = installation()?;
    let mut digest = Sha256::new();
    for path in [exe, script] {
        digest.update(Sha256::digest(fs::read(path).map_err(|_| MISSING)?));
    }
    Ok(digest.finalize().into())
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
    record.arguments(interactive)?;
    let bus = channel::open()?;
    let current = vault::load()?.ok_or(CHANGED)?;
    super::check_revision(Some(&current), Some(&record.revision))?;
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
    serde_json::to_vec(&(
        &record.plan,
        &record.validate_account()?.username,
        record.fingerprint,
    ))
    .map_err(|_| FAILED)
}

pub(crate) fn launch(bytes: &[u8], streams: [UnixStream; 3]) -> Result<Child> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(FAILED);
    }
    let (plan, username, expected): (Plan, String, [u8; 32]) =
        serde_json::from_slice(bytes).map_err(|_| FAILED)?;
    let mut record = Record {
        plan,
        account: Some(Account {
            username,
            password: String::new(),
        }),
        fingerprint: expected,
        revision: String::new(),
        automatic: false,
        maintain: false,
    };
    // Validate the typed plan again as root. Password data arrives only on CLI stdin.
    record.plan.options.remember = false;
    let args = record.arguments(true)?;
    let (exe, script) = installation()?;
    if fingerprint()? != expected {
        return Err(CHANGED);
    }
    require_idle(running())?;
    let [input, out, err] = streams.map(|s| Stdio::from(OwnedFd::from(s)));
    Command::new(exe)
        .arg(format!("--script={}", script.display()))
        .args(args)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(input)
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|_| FAILED)
}
