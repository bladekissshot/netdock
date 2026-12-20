//! Browser leg of official Codex authorization. Only the one-use loopback
//! address is passed to the browser. Codex owns its separate OAuth callback.
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const MISSING: &str = "未找到标准安装的 Chrome 或 Edge，无法通过专用代理登录";
const LOCAL: &str = "无法建立本机临时登录页面";
const LAUNCH: &str = "专用登录浏览器启动失败";
const TIMEOUT: &str = "专用浏览器未在限时内打开登录页面";
const STEP: Duration = Duration::from_millis(100);

pub fn find() -> Option<PathBuf> {
    for relative in [
        r"Google\Chrome\Application\chrome.exe",
        r"Microsoft\Edge\Application\msedge.exe",
    ] {
        for root in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(dir) = env::var_os(root) {
                let path = PathBuf::from(dir).join(relative);
                if crate::bindings::check_local_file(&path).is_ok() {
                    return Some(path);
                }
            }
        }
    }
    None
}

fn command(exe: &Path, profile: &Path, port: u16, local: &str) -> Command {
    let mut data = std::ffi::OsString::from("--user-data-dir=");
    data.push(profile);
    let mut cmd = Command::new(exe);
    cmd.arg(data)
        .arg(format!("--proxy-server=http://127.0.0.1:{port}"))
        .args([
            "--proxy-bypass-list=localhost;127.0.0.1;[::1]",
            "--disable-quic",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-background-mode",
            "--disable-sync",
            "--disable-component-update",
            "--dns-prefetch-disable",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
        ])
        .arg(
            if exe
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case("msedge.exe"))
            {
                "--inprivate"
            } else {
                "--incognito"
            },
        )
        .arg(local)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn launch(exe: &Path, port: u16, local: &str) -> Result<(), String> {
    let profile = env::temp_dir().join(format!("netdock-login-{}", Uuid::new_v4()));
    fs::create_dir(&profile).map_err(|_| LAUNCH)?;
    let mut browser = match command(exe, &profile, port, local).spawn() {
        Ok(child) => child,
        Err(_) => {
            let _ = fs::remove_dir(&profile);
            return Err(LAUNCH.into());
        }
    };
    // Independent, visible browser. Never signal a process or remove a profile
    // belonging to an existing browser. Chromium subprocesses may release their
    // locks slightly later than the main process.
    let _ = thread::Builder::new()
        .name("codex-browser-cleanup".into())
        .spawn(move || {
            if browser.wait().is_err() {
                return;
            }
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(500));
                if fs::remove_dir_all(&profile).is_ok() {
                    break;
                }
            }
        });
    Ok(())
}

fn matches_navigation(request: &[u8], host: &str, path: &str) -> bool {
    let Ok(header) = std::str::from_utf8(request) else {
        return false;
    };
    let mut lines = header.split("\r\n");
    if lines.next() != Some(format!("GET {path} HTTP/1.1").as_str()) {
        return false;
    }
    let mut valid_host = false;
    for line in lines {
        if line.is_empty() {
            return valid_host;
        }
        let Some((k, v)) = line.split_once(':') else {
            return false;
        };
        if k.eq_ignore_ascii_case("host") {
            if valid_host || v.trim() != host {
                return false;
            }
            valid_host = true;
        }
        // Disallow prefetched or embedded requests from spending the nonce.
        if (k.eq_ignore_ascii_case("sec-fetch-dest") && v.trim() != "document")
            || (k.eq_ignore_ascii_case("sec-fetch-mode") && v.trim() != "navigate")
            || k.eq_ignore_ascii_case("purpose")
            || k.eq_ignore_ascii_case("sec-purpose")
        {
            return false;
        }
    }
    false
}

fn navigation(stream: &mut TcpStream, host: &str, path: &str) -> io::Result<bool> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_millis(350)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let mut buffer = [0u8; 16384];
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut used = 0;
    while Instant::now() < deadline && used < buffer.len() {
        let n = stream.read(&mut buffer[used..])?;
        if n == 0 {
            break;
        }
        used += n;
        if buffer[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            return Ok(matches_navigation(&buffer[..used], host, path));
        }
    }
    Ok(false)
}

fn deliver(
    listener: TcpListener,
    path: &str,
    url: &str,
    mut check: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let host = listener.local_addr().map_err(|_| LOCAL)?.to_string();
    listener.set_nonblocking(true).map_err(|_| LOCAL)?;
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        check()?;
        let mut stream = match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => stream,
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(STEP);
                continue;
            }
            Err(_) => return Err(LOCAL.into()),
        };
        if !navigation(&mut stream, &host, path).unwrap_or(false) {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            continue;
        }
        check()?;
        drop(listener);
        return write!(stream,"HTTP/1.1 302 Found\r\nLocation: {url}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").map_err(|_|LOCAL.into());
    }
    Err(TIMEOUT.into())
}

pub fn open(
    exe: &Path,
    port: u16,
    url: &str,
    mut check: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    check()?;
    super::server::validate_link(url)?;
    if port == 0 || find().as_deref() != Some(exe) {
        return Err(MISSING.into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| LOCAL)?;
    let path = format!("/login/{}", Uuid::new_v4().simple());
    let local = format!("http://{}{path}", listener.local_addr().map_err(|_| LOCAL)?);
    launch(exe, port, &local)?;
    deliver(listener, &path, url, check)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_and_fresh_profile_only_on_command_line() {
        for (name, private) in [("chrome.exe", "--incognito"), ("msedge.exe", "--inprivate")] {
            let local = "http://127.0.0.1:50001/login/unique";
            let command = command(Path::new(name), Path::new(r"C:\Temp\unique"), 23000, local);
            let args: Vec<_> = command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            assert!(args.contains(&"--proxy-server=http://127.0.0.1:23000"));
            assert!(args.contains(&"--disable-quic") && args.contains(&"--disable-extensions"));
            assert!(args.contains(&r"--user-data-dir=C:\Temp\unique") && args.contains(&private));
            assert_eq!(args.last(), Some(&local));
            assert!(!args
                .iter()
                .any(|a| a.contains("openai.com") || a.contains("chatgpt.com")));
        }
    }

    #[test]
    fn rejects_non_navigation_wrong_host_and_repeated_host() {
        for header in [
            "GET /nonce HTTP/1.1\r\nHost: unrelated\r\n\r\n",
            "GET /nonce HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n",
            "GET /nonce HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Dest: image\r\n\r\n",
            "GET /nonce HTTP/1.1\r\nHost: localhost\r\nSec-Purpose: prefetch\r\n\r\n",
            "POST /nonce HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ] {
            assert!(!matches_navigation(
                header.as_bytes(),
                "localhost",
                "/nonce"
            ))
        }
    }

    #[test]
    fn loopback_delivery_requires_fresh_path_and_closes_listener() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = thread::spawn(move || {
            deliver(
                listener,
                "/test-only",
                "https://example.invalid/mock",
                || Ok(()),
            )
        });
        let response = |path: &str| {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            write!(stream,"GET {path} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n\r\n").unwrap();
            let mut data = String::new();
            stream.read_to_string(&mut data).unwrap();
            data
        };
        let missing = response("/other");
        assert!(missing.contains("404") && !missing.contains("Location:"));
        let redirect = response("/test-only");
        assert!(redirect.contains("302 Found\r\nLocation: https://example.invalid/mock\r\n"));
        assert!(redirect.contains("no-store") && redirect.contains("no-referrer"));
        sender.join().unwrap().unwrap();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_err());
    }
}
