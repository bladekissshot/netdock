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

fn peer(socket: &UnixStream) -> io::Result<(u32, i32)> {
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

impl Host {
    pub fn start(payload: &[u8], job: Job) -> Result<Self, &'static str> {
        if (tauri::is_dev() && !cfg!(test)) || payload.len() > LIMIT {
            return Err(FAILED);
        }
        let elevated = matches!(job, Job::OpenConnect(_) | Job::SingBox { tun: true });
        let oc = matches!(job, Job::OpenConnect(_));
        let dir = Path::new("/private/tmp").join(format!("netdock-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| FAILED)?;
        let dir = SocketDir(dir);
        let path = dir.0.join("control");
        let listener = UnixListener::bind(&path).map_err(|_| FAILED)?;
        listener.set_nonblocking(true).map_err(|_| FAILED)?;
        let mut launcher = launch(&path, elevated).map_err(|_| FAILED)?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let expected_uid = if elevated {
            0
        } else {
            unsafe { libc::geteuid() }
        };
        let mut pid = (!elevated).then_some(launcher.id() as i32);
        let mut accept = || loop {
            if Instant::now() >= deadline || launcher.try_wait().map_err(|_| FAILED)?.is_some() {
                return Err(FAILED);
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let (uid, actual) = peer(&stream).map_err(|_| FAILED)?;
                    if uid != expected_uid || *pid.get_or_insert(actual) != actual {
                        return Err(FAILED);
                    }
                    // Darwin inherits O_NONBLOCK from the listener. The handshake,
                    // selector and OpenConnect pipes use blocking read_exact.
                    stream.set_nonblocking(false).map_err(|_| FAILED)?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                Err(_) => return Err(FAILED),
            }
        };
        let result = (|| {
            let mut control = accept()?;
            // The authorization dialog may have remained open during a quit request.
            if let Job::OpenConnect(id) = job {
                if !crate::oc::permitted(id) {
                    return Err("本次启动已取消");
                }
            }
            control
                .set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|_| FAILED)?;
            control
                .set_read_timeout(Some(Duration::from_secs(25)))
                .map_err(|_| FAILED)?;
            control
                .write_all(&[u8::from(oc)])
                .and_then(|_| control.write_all(&(payload.len() as u32).to_be_bytes()))
                .and_then(|_| control.write_all(payload))
                .map_err(|_| FAILED)?;
            let mut host = Self {
                control,
                selector: None,
                stdin: None,
                stdout: None,
                stderr: None,
                status: None,
            };
            if oc {
                host.stdin = Some(accept()?);
                host.stdout = Some(accept()?);
                host.stderr = Some(accept()?);
            } else {
                let selector = accept()?;
                let timeout = Some(Duration::from_secs(15));
                selector.set_read_timeout(timeout).map_err(|_| FAILED)?;
                selector.set_write_timeout(timeout).map_err(|_| FAILED)?;
                host.selector = Some(selector);
            }
            let mut ready = [0];
            host.control.read_exact(&mut ready).map_err(|_| FAILED)?;
            if ready != [1] {
                return Err("未确认后台已启动，请检查端口、VPN 状态和系统授权");
            }
            host.control.set_nonblocking(true).map_err(|_| FAILED)?;
            Ok(host)
        })();
        thread::spawn(move || {
            let _ = launcher.wait();
        });
        result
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

    pub fn signal(&mut self) -> bool {
        self.control.write_all(&[1]).is_ok()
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
    let mut header = [0; 5];
    control.read_exact(&mut header).map_err(|_| FAILED)?;
    let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    if size > LIMIT {
        return Err(FAILED);
    }
    let mut payload = Zeroizing::new(vec![0; size]);
    control.read_exact(&mut payload).map_err(|_| FAILED)?;
    control.set_nonblocking(true).map_err(|_| FAILED)?;
    let oc = header[0] == 1;
    // Serialize OC launches across desktop sessions, including the final instance check.
    let _oc_lock = if oc {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open("/private/var/run/app.netdock.desktop.oc.lock")
            .map_err(|_| FAILED)?;
        file.try_lock().map_err(|_| FAILED)?;
        Some(file)
    } else {
        None
    };
    let (mut child, ports) = if oc {
        (
            crate::oc::macos::launch(&payload, [connect()?, connect()?, connect()?])?,
            [0; 2],
        )
    } else {
        let uid = peer(&control).map_err(|_| FAILED)?.0;
        crate::singbox::runtime::launch(&payload, uid, connect()?)?
    };
    drop(payload);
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
            match control.read(&mut [0]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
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
