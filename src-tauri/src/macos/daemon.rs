//! Installed by the user once with launchd. The daemon accepts only the
//! approved user's NetDock signing identity. No command strings, file
//! names or executable paths are accepted from the caller.
use super::{peer, receive_payload, send_payload};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};
use uuid::Uuid;

pub(crate) const BASE: &str = "/Library/PrivilegedHelperTools/app.netdock.desktop";
const SOCKET: &str = "/private/var/run/app.netdock.desktop/service";
const PLIST: &str = "/Library/LaunchDaemons/app.netdock.desktop.plist";
const OFFLINE: &str = "NetDock 系统服务未就绪，请检查常驻服务或更新安装。";
const DENIED: &str = "NetDock 常驻服务拒绝了此客户端或请求";
const INCOMPATIBLE: &str = "需要升级 NetDock 常驻服务";
const PROTOCOL: u64 = 1;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Ping,
    Host(Uuid),
    Proxy(Value),
}

pub(crate) fn installed() -> bool {
    !tauri::is_dev() && Path::new(PLIST).is_file()
}

pub(crate) fn executable() -> PathBuf {
    Path::new(BASE).join("NetDock.bundle/Contents/MacOS/netdock")
}

pub(crate) fn is_service() -> bool {
    (unsafe { libc::geteuid() == 0 }) && env::current_exe().is_ok_and(|p| p == executable())
}

pub(crate) fn allowed_code(stream: &UnixStream) -> bool {
    unsafe extern "C" {
        fn nd_trusted_client(fd: i32) -> bool;
    }
    unsafe { nd_trusted_client(stream.as_raw_fd()) }
}

fn timeouts(stream: &UnixStream) -> Result<()> {
    let timeout = Some(Duration::from_secs(6));
    stream
        .set_read_timeout(timeout)
        .and_then(|_| stream.set_write_timeout(timeout))
        .map_err(|_| OFFLINE)
}

fn rpc(request: &Request) -> Result<Value> {
    let mut socket = UnixStream::connect(SOCKET).map_err(|_| OFFLINE)?;
    if peer(&socket).map_err(|_| DENIED)?.0 != 0 {
        return Err(DENIED);
    }
    timeouts(&socket)?;
    send_payload(
        &mut socket,
        &serde_json::to_vec(request).map_err(|_| DENIED)?,
    )?;
    let mut result = [0];
    socket.read_exact(&mut result).map_err(|_| OFFLINE)?;
    if result != [1] {
        return Err(DENIED);
    }
    serde_json::from_slice(&receive_payload(&mut socket)?).map_err(|_| OFFLINE)
}

pub(super) fn start_host(id: Uuid) -> Result<bool> {
    if !installed() {
        return Ok(false);
    }
    rpc(&Request::Host(id))?;
    Ok(true)
}

pub(crate) fn write_proxy(request: &Value) -> Result<Option<Value>> {
    if !installed() {
        return Ok(None);
    }
    rpc(&Request::Proxy(request.clone())).map(Some)
}

fn proxy_scope(request: &Value) -> bool {
    let (Some(service), Some(before), Some(after)) = (
        request["service"].as_str(),
        request["expected"].as_object(),
        request["desired"].as_object(),
    ) else {
        return false;
    };
    if Uuid::parse_str(service).is_err() {
        return false;
    }
    // The desktop may also restore the original proxy values. Never grant
    // access to auto-configuration, discovery or other network settings.
    before.keys().chain(after.keys()).all(|k| {
        if before.get(k) == after.get(k) {
            return true;
        }
        let next = after.get(k);
        match k.as_str() {
            "HTTPEnable" | "HTTPSEnable" | "SOCKSEnable" | "ExcludeSimpleHostnames" => {
                next.is_none_or(|v| v.is_boolean() || matches!(v.as_u64(), Some(0 | 1)))
            }
            "HTTPPort" | "HTTPSPort" => next.is_none_or(|v| v.as_u64().is_some_and(|p| p <= 65535)),
            "HTTPProxy" | "HTTPSProxy" => {
                next.is_none_or(|v| v.as_str().is_some_and(|s| s.len() <= 255))
            }
            "ExceptionsList" => {
                next.is_none_or(|v| v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
            }
            _ => false,
        }
    })
}

fn dispatch(mut socket: UnixStream, uid: u32) -> Result<()> {
    let (user, pid) = peer(&socket).map_err(|_| DENIED)?;
    timeouts(&socket)?;
    if user != uid || !allowed_code(&socket) {
        let _ = socket.write_all(&[0]);
        return Err(DENIED);
    }
    let request: Request =
        serde_json::from_slice(&receive_payload(&mut socket)?).map_err(|_| DENIED)?;
    let mut job = None;
    let answer = match request {
        Request::Ping => json!({"ready":true, "protocol":PROTOCOL}),
        Request::Host(id) => {
            job = Some(Path::new("/private/tmp").join(format!("netdock-{id}/control")));
            Value::Null
        }
        Request::Proxy(msg) if proxy_scope(&msg) => {
            crate::singbox::native_proxy(msg).map_err(|_| OFFLINE)?
        }
        _ => return Err(DENIED),
    };
    socket.write_all(&[1]).map_err(|_| OFFLINE)?;
    send_payload(
        &mut socket,
        &serde_json::to_vec(&answer).map_err(|_| OFFLINE)?,
    )?;
    if let Some(path) = job {
        // The callback socket must belong to the peer authenticated above.
        // Keep the peer socket alive until its identity has been checked.
        super::serve_job(&path, pid)?;
    }
    Ok(())
}

fn serve(uid: u32) -> io::Result<()> {
    if uid == 0 || !is_service() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = PathBuf::from(SOCKET);
    let parent = path.parent().unwrap();
    if !parent.exists() {
        fs::create_dir(parent)?;
    }
    let m = fs::symlink_metadata(parent)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o711))?;
    let lock = fs::File::create(parent.join("daemon.lock"))?;
    lock.try_lock().map_err(io::Error::other)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(&path, Some(uid), None)?;
    static JOBS: AtomicUsize = AtomicUsize::new(0);
    for incoming in listener.incoming() {
        let Ok(socket) = incoming else { continue };
        if JOBS.load(Ordering::Relaxed) >= 12 {
            continue;
        }
        JOBS.fetch_add(1, Ordering::Relaxed);
        if thread::Builder::new()
            .name("netdock-service".into())
            .spawn(move || {
                let _ = dispatch(socket, uid);
                JOBS.fetch_sub(1, Ordering::Relaxed);
            })
            .is_err()
        {
            JOBS.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn status() -> Result<()> {
    let info = rpc(&Request::Ping)?;
    if info["protocol"] == PROTOCOL {
        Ok(())
    } else {
        Err(INCOMPATIBLE)
    }
}

pub(crate) fn has_vault() -> bool {
    Path::new(BASE).join("vault-v1").is_file()
}

// A service upgrade is only necessary for a previous signing identity or
// an incompatible wire protocol. A temporarily offline job recovers via launchd.
pub(crate) fn migrate() -> Result<()> {
    if !installed() {
        return Ok(());
    }
    if has_vault() && !matches!(status(), Err(DENIED | INCOMPATIBLE)) {
        return Ok(());
    }
    let app = PathBuf::from(env::var_os("HOME").ok_or(OFFLINE)?).join("Applications/NetDock.app");
    if env::current_exe().map_err(|_| OFFLINE)? != app.join("Contents/MacOS/netdock") {
        return Ok(());
    }
    let result = std::process::Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(app.join("Contents/Resources/install-mac-service.py"))
        .arg("--authorize")
        .status()
        .map_err(|_| OFFLINE)?;
    if !result.success() {
        return Err("未完成后台升级。重新打开 NetDock 可再次授权。");
    }
    status()?;
    crate::oc::macos::authorize_upgrade()
}

pub(crate) fn entry() {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(|s| s.to_str()) {
        Some("--netdock-service") => {
            let uid = args
                .next()
                .and_then(|v| v.to_string_lossy().parse().ok())
                .unwrap_or(0);
            std::process::exit(i32::from(serve(uid).is_err()));
        }
        Some("--netdock-service-status") => {
            match status() {
                Ok(_) => println!("NetDock 后台认证通过"),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
            std::process::exit(0);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_changes_are_limited_to_owned_fields() {
        let mut request = json!({"service":Uuid::new_v4().to_string(),"expected":{"HTTPEnable":0,"ProxyAutoConfigEnable":0},"desired":{"ProxyAutoConfigEnable":0,"HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":10808}});
        assert!(proxy_scope(&request));
        request["desired"]["ProxyAutoConfigEnable"] = json!(1);
        assert!(!proxy_scope(&request));
    }

    #[test]
    fn peer_matches_service_identity() {
        let (socket, _other) = UnixStream::pair().unwrap();
        assert!(allowed_code(&socket));
    }
}
