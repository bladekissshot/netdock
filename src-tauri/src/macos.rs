//! A per-session supervisor owns exactly one child. The WebView stays unprivileged.
//! Control and stdio use separate, peer-checked Unix sockets. EOF requests cleanup.
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::{
        fs::DirBuilderExt,
        io::AsRawFd,
        net::{UnixListener, UnixStream},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) mod daemon;

pub(crate) fn wake_generation() -> u32 {
    unsafe extern "C" {
        fn nd_wakes() -> u32;
    }
    unsafe { nd_wakes() }
}

pub(crate) fn observe_wake() {
    unsafe extern "C" {
        fn nd_observe_wake();
    }
    unsafe {
        nd_observe_wake();
    }
}

const SWITCH: &str = "--netdock-mac-host";
const FAILED: &str = "无法启动受管后台，请检查系统授权和应用安装";
const LIMIT: usize = 4 * 1024 * 1024;
const TICK: Duration = Duration::from_millis(80);

pub enum Job {
    OpenConnect(u64),
    SingBox { tun: bool },
}

pub struct Host {
    control: UnixStream,
    pub selector: Option<UnixStream>,
    pub stdin: Option<UnixStream>,
    pub stdout: Option<UnixStream>,
    pub stderr: Option<UnixStream>,
    status: Option<ExitStatus>,
}

struct SocketDir(PathBuf);
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("control"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(crate) fn peer(socket: &UnixStream) -> io::Result<(u32, i32)> {
    let fd = socket.as_raw_fd();
    let (mut uid, mut gid, mut pid) = (0, 0, 0i32);
    let mut len = size_of_val(&pid) as libc::socklen_t;
    // SAFETY: all output pointers refer to initialized native-sized integers.
    unsafe {
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0
            || libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut pid).cast(),
                &mut len,
            ) != 0
            || pid <= 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok((uid, pid))
}

fn launch(path: &Path, elevated: bool) -> io::Result<Child> {
    let exe = env::current_exe()?;
    #[cfg(not(test))]
    let mut cmd = if elevated {
        // Only the executable, random socket path and numeric parent PID go to AppleScript.
        let mut cmd = Command::new("/usr/bin/osascript");
        let script = r#"on run argv
            set tool to quoted form of (item 1 of argv)
            set endpoint to quoted form of (item 2 of argv)
            set parentID to quoted form of (item 3 of argv)
            do shell script ("exec " & tool & " --netdock-mac-host " & endpoint & " " & parentID) with administrator privileges
        end run"#;
        cmd.args(["-e", script]).arg(exe);
        cmd
    } else {
        let mut cmd = Command::new(exe);
        cmd.arg(SWITCH);
        cmd
    };
    #[cfg(test)]
    let mut cmd = {
        if elevated {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut cmd = Command::new(exe);
        cmd.args(["--exact", "macos::fixture_host", "--ignored", "--nocapture"])
            .env("ND_TEST_SOCKET", path)
            .env("ND_TEST_PARENT", std::process::id().to_string());
        cmd
    };
    #[cfg(not(test))]
    cmd.arg(path).arg(std::process::id().to_string());
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

pub(crate) fn send_payload(stream: &mut UnixStream, data: &[u8]) -> Result<(), &'static str> {
    if data.len() > LIMIT {
        return Err("后台配置过大");
    }
    stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(data))
        .map_err(|_| "发送后台配置失败")
}

pub(crate) fn receive_payload(stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).map_err(|_| FAILED)?;
    let size = u32::from_be_bytes(header) as usize;
    if size > LIMIT {
        return Err(FAILED);
    }
    let mut payload = Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut payload).map_err(|_| FAILED)?;
    Ok(payload)
}

fn ack(stream: &mut UnixStream, failure: &'static str) -> Result<(), &'static str> {
    let mut byte = [0];
    stream.read_exact(&mut byte).map_err(|_| failure)?;
    match byte[0] {
        1 => Ok(()),
        2 => Err("VPN 进程锁被其他受管实例占用"),
        3 => Err("VPN 启动参数或组件不可用"),
        4 => Err("尚有其他 VPN 进程或进程状态不明"),
        5 => Err("OpenConnect 系统进程启动失败"),
        6 => Err("sing-box 后台未通过配置和文件校验"),
        7 => Err("无法打开 VPN 进程锁文件"),
        _ => Err(failure),
    }
}

impl Host {
    fn prepare(oc: Option<&[u8]>, elevated: bool) -> Result<Self, &'static str> {
        let id = uuid::Uuid::new_v4();
        let dir = Path::new("/private/tmp").join(format!("netdock-{id}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "无法创建后台通信目录")?;
        let dir = SocketDir(dir);
        let path = dir.0.join("control");
        let listener = UnixListener::bind(&path).map_err(|_| "无法建立后台监听")?;
        listener.set_nonblocking(true).map_err(|_| FAILED)?;
        let delegated = elevated && daemon::start_host(id)?;
        let mut launcher = if delegated {
            None
        } else {
            Some(launch(&path, elevated).map_err(|_| "无法发起后台授权")?)
        };
        let deadline = Instant::now() + Duration::from_secs(if delegated { 8 } else { 120 });
        let expected_uid = if elevated {
            0
        } else {
            unsafe { libc::geteuid() }
        };
        let mut pid = launcher
            .as_ref()
            .filter(|_| !elevated)
            .map(|p| p.id() as i32);
        let mut accept = || loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let (uid, actual) = peer(&stream).map_err(|_| "无法识别后台连接进程")?;
                    if uid != expected_uid || *pid.get_or_insert(actual) != actual {
                        return Err("后台身份与预期不符");
                    }
                    stream.set_nonblocking(false).map_err(|_| FAILED)?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Some(child) = launcher.as_mut() {
                        if child.try_wait().map_err(|_| FAILED)?.is_some() {
                            return Err("授权程序在建立后台连接前退出");
                        }
                    }
                    if Instant::now() >= deadline {
                        return Err("等待后台通信通道超时");
                    }
                    thread::sleep(TICK)
                }
                Err(_) => return Err("后台通道接收失败"),
            }
        };
        let result = (|| {
            let mut control = accept()?;
            control
                .set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|_| FAILED)?;
            control
                .set_read_timeout(Some(Duration::from_secs(25)))
                .map_err(|_| FAILED)?;
            control
                .write_all(&[u8::from(oc.is_some())])
                .map_err(|_| "发送后台类型失败")?;
            let mut host = Self {
                control,
                selector: None,
                stdin: None,
                stdout: None,
                stderr: None,
                status: None,
            };
            if let Some(payload) = oc {
                host.stdin = Some(accept()?);
                host.stdout = Some(accept()?);
                host.stderr = Some(accept()?);
                send_payload(&mut host.control, payload)?;
            } else {
                let selector = accept()?;
                let timeout = Some(Duration::from_secs(15));
                selector.set_read_timeout(timeout).map_err(|_| FAILED)?;
                selector.set_write_timeout(timeout).map_err(|_| FAILED)?;
                host.selector = Some(selector);
            }
            ack(&mut host.control, "后台准备阶段中断")?;
            Ok(host)
        })();
        if let Some(mut launcher) = launcher {
            thread::spawn(move || {
                let _ = launcher.wait();
            });
        }
        result
    }

    pub(crate) fn check_authorized_hosts(payload: &[u8]) -> Result<(), &'static str> {
        // Rehearse exactly the production handshake. Drop before activation:
        // helpers hold no VPN credentials and never modify the route table.
        let _vpn = Self::prepare(Some(payload), true)?;
        let _tun = Self::prepare(None, true)?;
        Ok(())
    }

    fn activate(mut self, config: Option<&[u8]>) -> Result<Self, &'static str> {
        self.control.write_all(&[1]).map_err(|_| "后台已离线")?;
        if let Some(data) = config {
            send_payload(&mut self.control, data)?;
        }
        ack(&mut self.control, "后台未确认子进程启动")?;
        self.control.set_nonblocking(true).map_err(|_| FAILED)?;
        Ok(self)
    }

    pub fn start(payload: &[u8], job: Job) -> Result<Self, &'static str> {
        if (tauri::is_dev() && !cfg!(test)) || payload.len() > LIMIT {
            return Err(FAILED);
        }
        match job {
            Job::OpenConnect(id) => {
                let host = Self::prepare(Some(payload), true)?;
                if !crate::oc::permitted(id) {
                    return Err("本次启动已取消");
                }
                host.activate(None)
            }
            Job::SingBox { tun } => {
                let host = Self::prepare(None, tun)?;
                host.activate(Some(payload))
            }
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_none() {
            let mut code = [1];
            match self.control.read(&mut code) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Ok(1) => (),
                _ => code[0] = 1,
            }
            self.status = Some(ExitStatus::from_raw(i32::from(code[0]) << 8));
        }
        Ok(self.status)
    }

    pub(crate) fn reconnect(&mut self) -> bool {
        self.control.write_all(&[2]).is_ok()
    }
    pub fn signal(&mut self) -> bool {
        self.control.write_all(&[1]).is_ok()
    }
}

// Tauri's notification socket is bound asynchronously. Serialize launches
// before WebView creation, including launches from a different bundle path.
pub(crate) fn desktop_lock() -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::path::PathBuf::from(std::env::var_os("HOME").expect("缺少用户目录"))
        .join("Library/Application Support/app.netdock.desktop");
    std::fs::create_dir_all(&dir).expect("无法创建 NetDock 目录");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("desktop.lock"))
        .expect("无法打开 NetDock 单例锁");
    match file.try_lock() {
        Ok(()) => file,
        Err(std::fs::TryLockError::WouldBlock) => {
            unsafe extern "C" {
                fn nd_activate_existing();
            }
            unsafe { nd_activate_existing() };
            std::process::exit(0);
        }
        Err(std::fs::TryLockError::Error(err)) => panic!("无法锁定 NetDock 实例: {err}"),
    }
}

// This process never enters Tauri's event loop or opens the user's Keychain.
pub fn worker() {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some(SWITCH.as_ref()) {
        return;
    }
    let result = match (args.next(), args.next(), args.next()) {
        (Some(path), Some(pid), None) if !tauri::is_dev() => {
            supervise(Path::new(&path), pid.to_string_lossy().parse().unwrap_or(0))
        }
        _ => Err(FAILED),
    };
    std::process::exit(i32::from(result.is_err()));
}

fn supervise(path: &Path, parent: i32) -> Result<(), &'static str> {
    // Only the desktop binary that requested authorization may send the job.
    let mut process_path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most the supplied number of bytes.
    let size = unsafe {
        libc::proc_pidpath(
            parent,
            process_path.as_mut_ptr().cast(),
            process_path.len() as u32,
        )
    };
    if size <= 0 {
        return Err(FAILED);
    }
    let expected = env::current_exe().map_err(|_| FAILED)?;
    let end = process_path.iter().position(|&b| b == 0).ok_or(FAILED)?;
    if &process_path[..end] != expected.as_os_str().as_encoded_bytes() {
        return Err(FAILED);
    }
    serve_job(path, parent)
}

fn serve_job(path: &Path, parent: i32) -> Result<(), &'static str> {
    let connect = || {
        let socket = UnixStream::connect(path).map_err(|_| FAILED)?;
        if peer(&socket).map_err(|_| FAILED)?.1 != parent {
            return Err(FAILED);
        }
        Ok(socket)
    };
    let mut control = connect()?;
    control
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| FAILED)?;
    let mut kind = [0];
    control.read_exact(&mut kind).map_err(|_| FAILED)?;
    let oc = kind == [1];
    let mut lock = None;
    let mut vpn = None;
    let mut selector = None;
    if oc {
        use std::os::unix::fs::OpenOptionsExt;
        let streams = [connect()?, connect()?, connect()?];
        let payload = receive_payload(&mut control)?;
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open("/private/var/run/app.netdock.desktop.oc.lock")
            .map_err(|_| {
                let _ = control.write_all(&[7]);
                FAILED
            })?;
        file.try_lock().map_err(|_| {
            let _ = control.write_all(&[2]);
            FAILED
        })?;
        lock = Some(file);
        vpn = Some(
            crate::oc::macos::prepare(&payload, streams).map_err(|error| {
                let _ = control.write_all(&[3]);
                error
            })?,
        );
    } else {
        selector = Some(connect()?);
    }
    let _oc_lock = lock;
    control.write_all(&[1]).map_err(|_| FAILED)?;
    control
        .set_read_timeout(Some(Duration::from_secs(360)))
        .map_err(|_| FAILED)?;
    let mut go = [0];
    control.read_exact(&mut go).map_err(|_| FAILED)?;
    if go != [1] {
        return Err(FAILED);
    }
    control
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| FAILED)?;
    let (mut child, ports) = if let Some(cmd) = vpn {
        let child = crate::oc::macos::launch(cmd).map_err(|error| {
            let _ = control.write_all(&[if error == crate::oc::BUSY { 4 } else { 5 }]);
            error
        })?;
        (child, [0; 2])
    } else {
        let uid = peer(&control).map_err(|_| FAILED)?.0;
        let payload = receive_payload(&mut control)?;
        crate::singbox::runtime::launch(&payload, uid, selector.ok_or(FAILED)?).map_err(
            |error| {
                let _ = control.write_all(&[6]);
                error
            },
        )?
    };
    if control.set_nonblocking(true).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(FAILED);
    }
    let ready = oc || crate::singbox::runtime::ready(&mut child, ports);
    let announced = control.write_all(&[u8::from(ready)]).is_ok();
    let mut stopping = !ready || !announced;
    let mut notify = stopping;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| FAILED)? {
            if ready {
                let _ = control.write_all(&[u8::from(!status.success())]);
            }
            return Ok(());
        }
        if !stopping {
            let mut request = [0];
            match control.read(&mut request) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Ok(1) if oc && request[0] == 2 => {
                    // OpenConnect documents SIGUSR2 as a reconnect using
                    // the current session. Only signal our own unreaped CLI.
                    unsafe {
                        libc::kill(child.id() as i32, libc::SIGUSR2);
                    }
                }
                Ok(1) => notify = true,
                _ => {
                    stopping = true;
                    notify = true;
                }
            }
        }
        if notify {
            // Only this thread waits on this child. An unreaped PID cannot be reused.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGINT);
            }
            notify = false;
        }
        thread::sleep(TICK);
    }
}

#[cfg(test)]
#[test]
#[ignore = "private supervisor entry for loopback tests"]
fn fixture_host() {
    let path = env::var_os("ND_TEST_SOCKET").unwrap();
    let parent = env::var("ND_TEST_PARENT").unwrap().parse().unwrap();
    supervise(Path::new(&path), parent).unwrap();
}
