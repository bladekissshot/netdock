//! One random local-only named pipe per launch. Both sides verify their peer
//! before exchanging any JSON. The helper never receives credentials as flags.
use super::*;
use std::os::windows::ffi::OsStrExt;
use uuid::Uuid;
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    },
    System::{Com::*, Pipes::*},
    UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    },
};

const SWITCH: &str = "--netdock-singbox";
const PRIVILEGE: &str = "未获得 Windows 授权，未启动 TUN";
const LOST: &str = "sing-box 后台通道不可用";

fn name(id: Uuid) -> String {
    format!(r"\\.\pipe\NetDock.SingBox.{id}")
}

pub(super) fn argument() -> Option<Uuid> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != SWITCH {
        return None;
    }
    let id = args.next().and_then(|s| Uuid::parse_str(s.to_str()?).ok());
    match id {
        Some(id) if args.next().is_none() => Some(id),
        _ => std::process::exit(1),
    }
}

fn spawn(id: Uuid, tun: bool) -> Result<OwnedHandle, String> {
    if !tun {
        let exe = std::env::current_exe().map_err(|_| FAILED)?;
        let mut cmd = Command::new(exe);
        #[cfg(not(test))]
        cmd.args([SWITCH, &id.to_string()]);
        #[cfg(test)]
        cmd.args([
            "--exact",
            &format!(
                "{}::tests::fixture_host",
                module_path!().split_once("::").unwrap().1
            ),
            "--ignored",
        ])
        .env("ND_SINGBOX_TEST_PIPE", id.to_string());
        return cmd
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(OwnedHandle::from)
            .map_err(|_| FAILED.into());
    }
    elevate(&format!("{SWITCH} {id}"))
}

pub(in super::super) fn elevate(arguments: &str) -> Result<OwnedHandle, String> {
    if cfg!(test) || tauri::is_dev() {
        return Err(PRIVILEGE.into());
    }
    let exe = std::env::current_exe().map_err(|_| FAILED)?;
    let file: Vec<_> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<_> = arguments.encode_utf16().chain(Some(0)).collect();
    thread::spawn(move || unsafe {
        if CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) < 0 {
            return Err(FAILED.into());
        }
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: windows_sys::core::w!("runas"),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        let ok = ShellExecuteExW(&mut info);
        CoUninitialize();
        if ok == 0 || info.hProcess.is_null() {
            return Err(PRIVILEGE.into());
        }
        Ok(OwnedHandle::from_raw_handle(info.hProcess))
    })
    .join()
    .map_err(|_| FAILED)?
}

fn available(channel: &File) -> Option<u32> {
    let mut n = 0;
    let ok = unsafe {
        PeekNamedPipe(
            channel.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut n,
            null_mut(),
        )
    };
    (ok != 0).then_some(n)
}

fn failure(process: &OwnedHandle) -> String {
    let mut code = 0;
    unsafe {
        WaitForSingleObject(process.as_raw_handle(), 500);
        GetExitCodeProcess(process.as_raw_handle(), &mut code);
    }
    match code {
        2 => PORT,
        3 => ADAPTER_BUSY,
        4 => CHANGED,
        5 => INVALID,
        6 => PRIVILEGE,
        7 => BAD_CONFIG,
        8 => ADAPTER_QUERY,
        9 => ADAPTER_TIMEOUT,
        10 => CORE_EXIT,
        _ => FAILED,
    }
    .into()
}

pub(super) fn launch(
    exe: &Path,
    config: &Value,
    tun: bool,
    ports: [u16; 2],
) -> Result<Running, String> {
    let payload =
        Zeroizing::new(serde_json::to_vec(&(exe, config, tun, ports)).map_err(|_| INVALID)?);
    if payload.is_empty() || payload.len() > LIMIT {
        return Err(INVALID.into());
    }
    let id = Uuid::new_v4();
    let pipe: Vec<u16> = name(id).encode_utf16().chain(Some(0)).collect();
    let mut channel = unsafe {
        let handle = CreateNamedPipeW(
            pipe.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            64,
            0,
            null(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(LOST.into());
        }
        File::from_raw_handle(handle)
    };
    let process = spawn(id, tun)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let handle = channel.as_raw_handle();
    loop {
        if Instant::now() >= deadline {
            return Err(LOST.into());
        }
        unsafe {
            let connected = ConnectNamedPipe(handle, null_mut()) != 0;
            if connected || GetLastError() == ERROR_PIPE_CONNECTED {
                let mut pid = 0;
                if GetNamedPipeClientProcessId(handle, &mut pid) == 0
                    || pid == 0
                    || GetProcessId(process.as_raw_handle()) != pid
                    || WaitForSingleObject(process.as_raw_handle(), 0) != WAIT_TIMEOUT
                {
                    return Err(LOST.into());
                }
                break;
            }
            if WaitForSingleObject(process.as_raw_handle(), 50) != WAIT_TIMEOUT {
                return Err(failure(&process));
            }
        }
    }
    // Non-blocking byte-mode pipe. Large frames can take multiple writes.
    for mut bytes in [
        &(payload.len() as u32).to_le_bytes()[..],
        payload.as_slice(),
    ] {
        while !bytes.is_empty() {
            if Instant::now() >= deadline {
                return Err(LOST.into());
            }
            match channel.write(&bytes[..bytes.len().min(32768)]) {
                Ok(0) => thread::sleep(TICK),
                Ok(n) => bytes = &bytes[n..],
                Err(_) => return Err(failure(&process)),
            }
        }
    }
    drop(payload);
    loop {
        if Instant::now() >= deadline {
            return Err("等待 sing-box 监听超时".into());
        }
        match available(&channel) {
            Some(n) if n < control::FRAME as u32 => thread::sleep(TICK),
            Some(_) => {
                let mut ack = Zeroizing::new([0; control::FRAME]);
                if channel.read_exact(&mut *ack).is_ok() && ack[0] == 1 {
                    return Ok(Running {
                        control: control::Controller::decode(&ack),
                        process,
                        channel: Some(channel),
                    });
                }
                return Err(failure(&process));
            }
            None => return Err(failure(&process)),
        }
    }
}

fn image(process: HANDLE) -> Result<Vec<u16>, String> {
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len) } == 0 {
        return Err(LOST.into());
    }
    path.truncate(len as usize);
    Ok(path)
}

fn connect(id: Uuid) -> Result<File, String> {
    let pipe = File::options()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name(id))
        .map_err(|_| LOST)?;
    unsafe {
        let mut pid = 0;
        if GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) == 0 {
            return Err(LOST.into());
        }
        let peer = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if peer.is_null() {
            return Err(LOST.into());
        }
        let peer = OwnedHandle::from_raw_handle(peer);
        if image(peer.as_raw_handle())? != image(GetCurrentProcess())? {
            return Err(LOST.into());
        }
    }
    Ok(pipe)
}

fn run(id: Uuid) -> Result<(), String> {
    let mut pipe = connect(id)?;
    let mut len = [0; 4];
    pipe.read_exact(&mut len).map_err(|_| LOST)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > LIMIT {
        return Err(INVALID.into());
    }
    let mut frame = Zeroizing::new(vec![0; len]);
    pipe.read_exact(&mut frame).map_err(|_| LOST)?;
    let (exe, config, tun, ports): (PathBuf, Value, bool, [u16; 2]) =
        serde_json::from_slice(&frame).map_err(|_| INVALID)?;
    drop(frame);
    let managed = validate_inputs(&config, tun, ports)?;
    if tun {
        if unsafe { IsUserAnAdmin() } == 0 || cfg!(test) {
            return Err(PRIVILEGE.into());
        }
        // Another process could have acquired the name during the UAC prompt.
        if adapter()?.is_some() {
            return Err(ADAPTER_BUSY.into());
        }
    }
    // Test harnesses may have a console. Only detach this single-purpose host.
    unsafe {
        FreeConsole();
        SetConsoleCtrlHandler(None, 0);
    }
    if available(&pipe).is_none() {
        return Err(LOST.into());
    }
    let mut core = Core::spawn(&exe, &config, false, tun)?;
    drop(config);
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut ready = false;
    while available(&pipe).is_some() {
        if core.child.try_wait().map_err(|_| FAILED)?.is_some() {
            return Err(CORE_EXIT.into());
        }
        if !ready {
            let bound = listening(core.child.id(), ports, managed)
                && core
                    .control
                    .as_ref()
                    .is_none_or(|api| api.bound(core.child.id()));
            if bound && (!tun || tun_up()) {
                if tun {
                    super::super::ipv6::on_tun_ready();
                }
                if pipe
                    .write_all(&*control::Controller::ack(
                        core.control.as_ref(),
                        core.child.id(),
                    ))
                    .is_err()
                {
                    break;
                }
                ready = true;
            } else if Instant::now() >= deadline {
                core.stop();
                return Err(if bound { ADAPTER_TIMEOUT } else { PORT }.into());
            }
        }
        thread::sleep(if ready {
            Duration::from_millis(250)
        } else {
            TICK
        });
    }
    core.stop();
    if ready {
        Ok(())
    } else {
        Err(LOST.into())
    }
}

pub(super) fn serve(id: Uuid) -> ! {
    let code = match run(id).err().as_deref() {
        None => 0,
        Some(PORT) => 2,
        Some(ADAPTER_BUSY) => 3,
        Some(CHANGED) => 4,
        Some(INVALID) => 5,
        Some(PRIVILEGE) => 6,
        Some(BAD_CONFIG) => 7,
        Some(ADAPTER_QUERY) => 8,
        Some(ADAPTER_TIMEOUT) => 9,
        Some(CORE_EXIT) => 10,
        _ => 1,
    };
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reserved worker entry for tests of a private launch"]
    fn fixture_host() {
        if let Ok(id) = std::env::var("ND_SINGBOX_TEST_PIPE") {
            serve(Uuid::parse_str(&id).unwrap());
        }
    }
}
