//! Use only the registered desktop package, never a user-supplied login program.
use std::{
    ffi::OsString,
    net::{IpAddr, TcpStream, ToSocketAddrs},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE},
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
        Storage::Packaging::Appx::{GetPackagePathByFullName, GetPackagesByPackageFamily},
        System::{Diagnostics::ToolHelp::*, RestartManager::*, Threading::*},
        UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    },
};

pub fn find() -> Option<PathBuf> {
    let family = w!("OpenAI.Codex_2p2nqsd0c76g0");
    let (mut count, mut length) = (0, 0);
    // Both API calls use sizes measured in UTF-16 code units. Package names
    // returned by Windows reference the buffer kept alive for this scope.
    unsafe {
        if GetPackagesByPackageFamily(family, &mut count, null_mut(), &mut length, null_mut())
            != ERROR_INSUFFICIENT_BUFFER
            || !(1..=64).contains(&count)
            || length > 32768
        {
            return None;
        }
        let mut names = vec![null_mut(); count as usize];
        let mut data = vec![0u16; length as usize];
        if GetPackagesByPackageFamily(
            family,
            &mut count,
            names.as_mut_ptr(),
            &mut length,
            data.as_mut_ptr(),
        ) != 0
        {
            return None;
        }
        for name in names.into_iter().take(count as usize) {
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            if GetPackagePathByFullName(name, &mut len, buf.as_mut_ptr()) != 0 || len < 2 {
                continue;
            }
            let exe = PathBuf::from(OsString::from_wide(&buf[..len as usize - 1]))
                .join(r"app\resources\codex.exe");
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

const CLOSE: &str =
    "未能确认 Codex 桌面端正常退出。请保存任务并完全退出桌面端后再试，未强制结束进程";

fn desktop_processes() -> Result<Vec<(RM_UNIQUE_PROCESS, u32)>, String> {
    let desktop = find()
        .and_then(|p| p.parent()?.parent().map(|path| path.join("ChatGPT.exe")))
        .ok_or("找不到已注册的 Codex 桌面应用")?;
    let mut result = Vec::new();
    // Never target arbitrary executables by basename. Compare the package
    // image and record its creation time so PID reuse cannot change the target.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(CLOSE.into());
        }
        let mut row = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut row);
        while ok != 0 {
            let len = row
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(row.szExeFile.len());
            if String::from_utf16_lossy(&row.szExeFile[..len]).eq_ignore_ascii_case("ChatGPT.exe") {
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, row.th32ProcessID);
                if handle.is_null() {
                    CloseHandle(snap);
                    return Err(CLOSE.into());
                }
                let mut buf = vec![0u16; 32768];
                let mut size = buf.len() as u32;
                let mut times = [windows_sys::Win32::Foundation::FILETIME::default(); 4];
                let valid = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0
                    && GetProcessTimes(
                        handle,
                        &mut times[0],
                        &mut times[1],
                        &mut times[2],
                        &mut times[3],
                    ) != 0;
                CloseHandle(handle);
                if !valid {
                    CloseHandle(snap);
                    return Err(CLOSE.into());
                }
                let path = PathBuf::from(OsString::from_wide(&buf[..size as usize]));
                if path.as_os_str().eq_ignore_ascii_case(desktop.as_os_str()) {
                    result.push((
                        RM_UNIQUE_PROCESS {
                            dwProcessId: row.th32ProcessID,
                            ProcessStartTime: times[0],
                        },
                        row.th32ParentProcessID,
                    ));
                }
            }
            ok = Process32NextW(snap, &mut row);
        }
        CloseHandle(snap);
        Ok(result)
    }
}
pub fn running() -> bool {
    desktop_processes().is_ok_and(|rows| !rows.is_empty())
}

pub fn close_for_switch() -> Result<bool, String> {
    let rows = desktop_processes()?;
    if rows.is_empty() {
        return Ok(false);
    }
    let roots: Vec<_> = rows
        .iter()
        .filter(|(_, parent)| !rows.iter().any(|(p, _)| p.dwProcessId == *parent))
        .collect();
    let [root] = roots.as_slice() else {
        return Err(CLOSE.into());
    };
    let target = root.0;
    struct Session(u32);
    impl Drop for Session {
        fn drop(&mut self) {
            unsafe {
                RmEndSession(self.0);
            }
        }
    }
    // A private Restart Manager session with exactly one registered GUI root.
    // Zero shutdown flags: respect an application veto. No force, no services,
    // no file registrations and no machine restart.
    unsafe {
        let mut id = 0;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        if RmStartSession(&mut id, 0, key.as_mut_ptr()) != 0 {
            return Err(CLOSE.into());
        }
        let _session = Session(id);
        if RmRegisterResources(id, 0, null(), 1, &target, 0, null()) != 0 {
            return Err(CLOSE.into());
        }
        let (mut needed, mut count, mut reasons) = (0, 1, 0);
        let mut found = RM_PROCESS_INFO::default();
        if RmGetList(id, &mut needed, &mut count, &mut found, &mut reasons) != 0
            || count != 1
            || reasons != 0
            || found.Process.dwProcessId != target.dwProcessId
            || found.Process.ProcessStartTime.dwHighDateTime
                != target.ProcessStartTime.dwHighDateTime
            || found.Process.ProcessStartTime.dwLowDateTime != target.ProcessStartTime.dwLowDateTime
        {
            return Err(CLOSE.into());
        }
        // The test build never issues a real shutdown request.
        if cfg!(test) {
            return Ok(true);
        }
        #[cfg(not(test))]
        if RmShutdown(id, 0, None) != 0 {
            return Err(CLOSE.into());
        }
    }
    for _ in 0..32 {
        std::thread::sleep(Duration::from_millis(250));
        if desktop_processes().is_ok_and(|r| r.is_empty()) {
            return Ok(true);
        }
    }
    Err(CLOSE.into())
}

#[cfg(test)]
#[test]
#[ignore = "verify package/PID mapping via Restart Manager, no shutdown"]
fn local_codex_package_identity() {
    assert!(running());
    assert_eq!(close_for_switch(), Ok(true));
    assert!(running());
}

pub fn open_chat() -> bool {
    // No account, provider, prompt or authorization URL in the deep link.
    unsafe {
        (ShellExecuteW(
            null_mut(),
            w!("open"),
            w!("codex://threads/new"),
            null(),
            null(),
            SW_SHOWNORMAL,
        ) as isize)
            > 32
    }
}

fn interface(ip: IpAddr) -> Option<MIB_IF_ROW2> {
    let mut dst = SOCKADDR_INET::default();
    // Read only the best route to the configured API target. An active
    // NetDock-TUN is not evidence of a working enterprise tunnel.
    unsafe {
        match ip {
            IpAddr::V4(addr) => {
                dst.Ipv4.sin_family = AF_INET;
                dst.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
            }
            IpAddr::V6(addr) => {
                dst.Ipv6.sin6_family = AF_INET6;
                dst.Ipv6.sin6_addr.u.Byte = addr.octets();
            }
        }
        let mut row = MIB_IF_ROW2::default();
        if GetBestInterfaceEx((&raw const dst).cast(), &mut row.InterfaceIndex) != 0
            || GetIfEntry2(&mut row) != 0
            || row.OperStatus != IfOperStatusUp
        {
            return None;
        }
        Some(row)
    }
}
fn vpn(ip: IpAddr) -> bool {
    interface(ip).is_some_and(|row| {
        let desc = String::from_utf16_lossy(&row.Description).to_lowercase();
        String::from_utf16_lossy(&row.Alias).trim_end_matches('\0') != "NetDock-TUN"
            && ["openconnect", "wintun", "tap-windows"]
                .iter()
                .any(|s| desc.contains(s))
    })
}
fn via_tun(ip: IpAddr) -> bool {
    interface(ip).is_some_and(|row| {
        String::from_utf16_lossy(&row.Alias).trim_end_matches('\0') == "NetDock-TUN"
    })
}

// Native socket, no proxy environment. Verify Windows' route before and after
// the handshake. This probes the TUN path, not an authenticated Codex request.
pub fn test_isp_tun(expected: IpAddr, region: Option<[u8; 2]>) -> bool {
    use std::io::{Read, Write};
    const HOST: &str = "www.cloudflare.com";
    let request = || -> Option<bool> {
        let candidate = (HOST, 443)
            .to_socket_addrs()
            .ok()?
            .find(|a| a.is_ipv4() && via_tun(a.ip()))?;
        let limit = Duration::from_secs(7);
        let socket = TcpStream::connect_timeout(&candidate, limit).ok()?;
        socket.set_read_timeout(Some(limit)).ok()?;
        socket.set_write_timeout(Some(limit)).ok()?;
        let mut tls = native_tls::TlsConnector::new()
            .ok()?
            .connect(HOST, socket)
            .ok()?;
        write!(tls,"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: NetDock-Route-Check/1\r\n\r\n").ok()?;
        let mut bytes = Vec::new();
        let mut buf = [0; 2048];
        while bytes.len() < 16384 {
            let n = tls.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
            let text = std::str::from_utf8(&bytes).ok()?;
            if let Some((headers, body)) = text.split_once("\r\n\r\n") {
                if !headers.starts_with("HTTP/1.1 200") {
                    return None;
                }
                let seen = body
                    .lines()
                    .find_map(|s| s.strip_prefix("ip=")?.trim().parse::<IpAddr>().ok());
                if seen == Some(expected)
                    && region.is_none_or(|code| {
                        body.lines().any(|s| {
                            s.trim()
                                .strip_prefix("loc=")
                                .is_some_and(|v| v.as_bytes() == code)
                        })
                    })
                {
                    return Some(via_tun(candidate.ip()));
                }
            }
        }
        None
    };
    request() == Some(true)
}

pub fn company(host: &str, port: u16) -> bool {
    if host.is_empty() || port == 0 {
        return false;
    }
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    let timeout = Duration::from_secs(5);
    addresses.take(8).any(|address| {
        if !vpn(address.ip()) {
            return false;
        }
        let Ok(socket) = TcpStream::connect_timeout(&address, timeout) else {
            return false;
        };
        if socket.set_read_timeout(Some(timeout)).is_err()
            || socket.set_write_timeout(Some(timeout)).is_err()
        {
            return false;
        }
        native_tls::TlsConnector::new().is_ok_and(|c| c.connect(host, socket).is_ok())
            && vpn(address.ip())
    })
}
