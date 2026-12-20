use super::{background, channel, diagnostics::Event, vault};
use super::{
    check_revision, dispatch, require_idle, Controller, Instance, Plan, Policy, Record, Request,
    Result, View, BUSY, CHANGED, NOT_READY,
};
use super::{gateway, Account};
use crate::bindings;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
};
use tauri::{AppHandle, Manager};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
            ERROR_NO_MORE_FILES, FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        },
        System::{
            Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
            Diagnostics::ToolHelp::*,
            Threading::{
                CreateMutexW, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenMutexW,
                OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, SYNCHRONIZATION_SYNCHRONIZE,
            },
        },
        UI::Shell::*,
    },
};

const UNKNOWN: &str = "无法排除现有 OpenConnect 实例，已禁止连接";
const MISSING: &str = "未检测到受支持的标准安装，请检查客户端和安装位置";
const FAILED: &str = "未能启动 OpenConnect，请核对权限、程序和配置";
const WORKER: &str = "--netdock-openconnect";
const READ_ONLY: &str = "开发服务器仅允许查看，请使用打包版 NetDock 管理连接";

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: each successful Win32 handle acquisition transfers exactly one handle here.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

const HOST_LOCK: *const u16 = w!("Global\\NetDock.OpenConnect.Launch.v1");

pub(super) fn host_present() -> Result<bool> {
    let handle = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, HOST_LOCK) };
    if !handle.is_null() {
        drop(Handle(handle));
        return Ok(true);
    }
    if unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(UNKNOWN)
    }
}

fn birth(process: HANDLE) -> Result<u64> {
    let mut t = [FILETIME::default(); 4];
    if unsafe { GetProcessTimes(process, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) } == 0 {
        return Err(FAILED);
    }
    Ok((t[0].dwHighDateTime as u64) << 32 | t[0].dwLowDateTime as u64)
}

// Retain the exact original process object; a restarted application reusing the
// same PID must not renew a previous worker's ownership.
pub(super) struct Parent {
    process: Handle,
}
impl Parent {
    fn open(pid: u32, created: u64) -> Result<Self> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(FAILED);
        }
        let guard = Handle(handle);
        if birth(handle)? != created {
            return Err(CHANGED);
        }
        Ok(Self { process: guard })
    }
    pub fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.process.0, 0) == WAIT_TIMEOUT }
    }
}

// Check all sessions, including elevated processes, without inspecting arguments or handles.
pub fn instance() -> Instance {
    observation().0
}

pub(super) fn running() -> Result<bool> {
    scan_processes().map(|(value, _)| value != Instance::Idle)
}

pub(super) fn observation() -> (Instance, Option<u32>) {
    scan_processes().unwrap_or((Instance::Unknown, None))
}

fn scan_processes() -> Result<(Instance, Option<u32>)> {
    let (mut gui, mut cli) = (false, None);
    // SAFETY: PROCESSENTRY32W is initialized with its documented size. The snapshot
    // owns all enumeration state and is closed on every return path.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(UNKNOWN);
        }
        let snapshot = Handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot.0, &mut entry) == 0 {
            return Err(UNKNOWN);
        }
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .ok_or(UNKNOWN)?;
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            gui |= name.eq_ignore_ascii_case("openconnect-gui.exe");
            if name.eq_ignore_ascii_case("openconnect.exe")
                && cli.replace(entry.th32ProcessID).is_some()
            {
                return Ok((Instance::Both, None));
            }
            if gui && cli.is_some() {
                return Ok((Instance::Both, None));
            }
            if Process32NextW(snapshot.0, &mut entry) == 0 {
                return if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok((
                        if gui {
                            Instance::Gui
                        } else if cli.is_some() {
                            Instance::Cli
                        } else {
                            Instance::Idle
                        },
                        cli,
                    ))
                } else {
                    Err(UNKNOWN)
                };
            }
        }
    }
}

// Never execute a path from WebView, PATH, a binding file or a user-supplied script.
fn program() -> Result<PathBuf> {
    let mut root = [0u16; 260];
    // SAFETY: the Windows API expects a writable MAX_PATH buffer.
    if unsafe {
        SHGetFolderPathW(
            null_mut(),
            CSIDL_PROGRAM_FILES as i32,
            null_mut(),
            0,
            root.as_mut_ptr(),
        )
    } != 0
    {
        return Err(MISSING);
    }
    let end = root.iter().position(|&c| c == 0).ok_or(MISSING)?;
    let directory = PathBuf::from(OsString::from_wide(&root[..end])).join("OpenConnect");
    check_installation(&directory)?;
    Ok(directory.join("openconnect.exe"))
}

// Passive checks only: no client process, tunnel creation or script execution.
fn check_installation(directory: &std::path::Path) -> Result<()> {
    for (name, error) in [
        ("openconnect.exe", MISSING),
        (
            "libopenconnect-5.dll",
            "缺少 OpenConnect 运行库，请修复 CLI 安装",
        ),
        ("wintun.dll", "缺少 Wintun 组件，请修复 CLI 安装"),
        ("vpnc-script-win.js", "缺少网络配置脚本，未允许连接"),
    ] {
        let file = directory.join(name);
        bindings::check_local_file(&file).map_err(|_| error)?;
        if file.metadata().map_err(|_| error)?.len() == 0 {
            return Err(error);
        }
    }
    Ok(())
}

pub(super) fn fingerprint() -> Result<[u8; 32]> {
    let path = program()?;
    let mut file = File::open(path).map_err(|_| MISSING)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 32768];
    loop {
        let count = file.read(&mut buf).map_err(|_| MISSING)?;
        if count == 0 {
            break;
        }
        hash.update(&buf[..count]);
    }
    Ok(hash.finalize().into())
}

fn view(saved: Option<Record>, notice: Option<&'static str>) -> View {
    View {
        instance: instance(),
        installation_error: program().err(),
        policy: saved.as_ref().map(Record::policy).unwrap_or_default(),
        revision: saved.as_ref().map(|r| r.revision.clone()),
        pinned: saved
            .as_ref()
            .is_some_and(|r| fingerprint() == Ok(r.fingerprint)),
        username: saved
            .as_ref()
            .and_then(|r| r.account.as_ref())
            .map(|a| a.username.clone()),
        plan: saved.map(|r| r.plan),
        notice,
        read_only: tauri::is_dev(),
    }
}

pub fn handle(app: &AppHandle, request: Request) -> Result<View> {
    if tauri::is_dev() {
        return match request {
            Request::Status => Ok(view(None, Some(READ_ONLY))),
            _ => Err(READ_ONLY),
        };
    }
    let state = app.state::<Controller>();
    let mut notice = if matches!(request, Request::Status) {
        // A startup request may still be awaiting UAC. Return its actual outcome.
        state.notice.lock().map_err(|_| FAILED)?
    } else {
        state
            .notice
            .try_lock()
            .map_err(|_| "已有操作进行中，请稍后刷新")?
    };
    if state.exiting.load(std::sync::atomic::Ordering::SeqCst)
        && !matches!(request, Request::Status)
    {
        return Err("正在退出，已暂停连接操作");
    }
    if !matches!(request, Request::Status) {
        let runtime = state.runtime.lock().map_err(|_| FAILED)?;
        if matches!(
            runtime.phase,
            super::Phase::Checking | super::Phase::Stopping | super::Phase::Starting
        ) {
            return Err("正在预检或切换状态，请稍后重试");
        }
        if runtime.owned.is_some() && runtime.phase == super::Phase::StopFailed {
            return Err("上次断开未确认，请先重试断开");
        }
        if runtime.owned.is_some()
            && matches!(
                request,
                Request::Save { .. } | Request::Forget { .. } | Request::Connect { .. }
            )
        {
            return Err("请先断开托管连接，再修改或删除方案");
        }
    }
    let connecting = matches!(
        request,
        Request::Connect {
            interactive: false,
            ..
        }
    );
    let mut saved = vault::load()?;
    match request {
        Request::Status => (),
        Request::Save {
            target,
            group,
            username,
            options,
            revision,
        } => {
            check_revision(saved.as_ref(), revision.as_deref())?;
            let plan = Plan {
                legacy_engine: None,
                target: gateway(&target)?,
                group,
                options: *options,
            };
            plan.validate()?;
            plan.options.arguments()?;
            let fingerprint = fingerprint()?;
            let mut account = Account {
                username,
                password: String::new(),
            };
            if plan.options.remember {
                let window = app.get_webview_window("main").ok_or(FAILED)?;
                account = vault::prompt(
                    window.hwnd().map_err(|_| FAILED)?.0,
                    &plan.target,
                    &account.username,
                )?;
            }
            let mut next = Record {
                plan,
                automatic: false,
                maintain: false,
                fingerprint,
                account: Some(account),
                revision: String::new(),
            };
            vault::store(&mut next)?;
            state
                .runtime
                .lock()
                .map_err(|_| FAILED)?
                .configure(Policy::Manual, false);
            saved = Some(next);
            *notice = Some("已保存，运行策略已重置为手动，未发起连接");
        }
        Request::Policy { revision, policy } => {
            let enabled = policy != Policy::Manual;
            check_revision(saved.as_ref(), Some(&revision))?;
            let record = saved.as_mut().ok_or(NOT_READY)?;
            if enabled && !record.plan.options.remember {
                return Err("请先授权保存登录凭据");
            }
            if enabled && fingerprint()? != record.fingerprint {
                return Err(CHANGED);
            }
            record.automatic = enabled;
            record.maintain = policy == Policy::Maintain;
            vault::store(record)?;
            state
                .runtime
                .lock()
                .map_err(|_| FAILED)?
                .configure(policy, false);
            *notice = Some(match policy {
                Policy::Manual => "已切换为手动，不主动断开已有连接",
                Policy::OnStart => "下次启动 NetDock 时尝试一次，不会立即连接",
                Policy::Maintain => "已启用保持连接，将校验当前状态并按需连接",
            });
        }
        Request::Forget { revision } => {
            check_revision(saved.as_ref(), Some(&revision))?;
            vault::forget()?;
            state
                .runtime
                .lock()
                .map_err(|_| FAILED)?
                .configure(Policy::Manual, false);
            saved = None;
            *notice = Some("已删除 NetDock 方案和凭据，不影响现有会话");
        }
        Request::Connect {
            revision,
            interactive,
        } => {
            check_revision(saved.as_ref(), Some(&revision))?;
            *notice = dispatch(saved.as_ref(), false, running, fingerprint, |r| {
                super::lifecycle::launch(app, &state, r, interactive)
            })?;
            if interactive {
                *notice = Some("后台认证中，请留意 Windows 密码或动态码提示。进度见诊断日志。");
            }
        }
    }
    if connecting && notice.is_some() {
        minimize_if_requested(app, saved.as_ref());
    }
    Ok(view(saved, *notice))
}

pub(super) fn minimize_if_requested(app: &AppHandle, saved: Option<&Record>) {
    if saved.is_some_and(|r| r.plan.options.minimize) {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.minimize();
        }
    }
}

// Only the separate native connection host is elevated, never the WebView.
// UAC receives process identity, a launch ID, revision and mode, never credentials.
pub(super) fn request_launch(record: &Record, interactive: bool, launch_id: u64) -> Result<()> {
    record.arguments(interactive)?;
    let bus = channel::open()?;
    bus.push(Event::Starting);
    let id = uuid::Uuid::parse_str(&record.revision).map_err(|_| CHANGED)?;
    let exe = std::env::current_exe().map_err(|_| FAILED)?;
    let file: Vec<_> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let mode = if interactive { "interactive" } else { "saved" };
    let parent = std::process::id();
    let created = birth(unsafe { GetCurrentProcess() })?;
    let params: Vec<_> = format!("{WORKER} {id} {mode} {parent} {created} {launch_id}\0")
        .encode_utf16()
        .collect();
    // ShellExecute uses COM. Use a dedicated STA, not the Tauri event loop.
    let result = std::thread::spawn(move || unsafe {
        if CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) < 0 {
            return Err(FAILED);
        }
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: w!("runas"),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: 1,
            ..Default::default()
        };
        let ok = ShellExecuteExW(&mut info);
        CoUninitialize();
        if ok == 0 || info.hProcess.is_null() {
            bus.push(Event::Cancelled);
            return Err("未获得 Windows 授权，未提交连接请求");
        }
        let process = Handle(info.hProcess);
        // A stale worker cannot acknowledge a launch from this desktop run.
        let mut code = 0;
        for _ in 0..if interactive { 1200 } else { 100 } {
            if WaitForSingleObject(process.0, 100) == WAIT_OBJECT_0 {
                if GetExitCodeProcess(process.0, &mut code) == 0 {
                    return Err(FAILED);
                }
                return match code {
                    2 => Err(BUSY),
                    3 => Err(CHANGED),
                    _ => Err(FAILED),
                };
            }
            if !bus.allowed(launch_id) {
                return Err("本次启动已取消");
            }
            if bus.current() == Some(launch_id) {
                return Ok(());
            }
        }
        Err("尚未确认后台启动，请检查 Windows 验证窗口和诊断日志，不要重复连接")
    })
    .join();
    result.map_err(|_| FAILED)?
}

pub fn worker() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(WORKER)) {
        return;
    }
    let Some(id) = args.next().and_then(|a| a.into_string().ok()) else {
        std::process::exit(1)
    };
    let interactive = match args.next().and_then(|s| s.into_string().ok()).as_deref() {
        Some("interactive") => true,
        Some("saved") => false,
        _ => std::process::exit(1),
    };
    let mut number = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .and_then(|v| v.parse::<u64>().ok())
    };
    let (Some(pid), Some(created), Some(launch_id)) = (number(), number(), number()) else {
        std::process::exit(1)
    };
    let Ok(pid) = u32::try_from(pid) else {
        std::process::exit(1)
    };
    if args.next().is_some() || tauri::is_dev() || unsafe { IsUserAnAdmin() } == 0 {
        std::process::exit(1);
    }
    std::process::exit(
        match run_worker(&id, interactive, pid, created, launch_id) {
            Ok(()) => 0,
            Err(BUSY) => 2,
            Err(CHANGED) => 3,
            Err(_) => 1,
        },
    );
}

fn run_worker(id: &str, interactive: bool, pid: u32, created: u64, launch_id: u64) -> Result<()> {
    let parent = Parent::open(pid, created)?;
    let bus = channel::open()?;
    if !parent.alive() || !bus.allowed(launch_id) {
        return Err(CHANGED);
    }
    // Hold the guard for the entire session, including any authentication dialogs.
    let mutex = unsafe { CreateMutexW(null(), 0, HOST_LOCK) };
    if mutex.is_null() {
        return Err(FAILED);
    }
    let _guard = Handle(mutex);
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return Err(BUSY);
    }
    require_idle(running())?;
    let record = vault::load()?.ok_or(CHANGED)?;
    check_revision(Some(&record), Some(id))?;
    let binary = program()?;
    if fingerprint()? != record.fingerprint {
        return Err(CHANGED);
    }
    background::run(&binary, record, interactive, &parent, launch_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_identity_needs_creation_time_and_detects_exit() {
        use std::os::windows::io::AsRawHandle;
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "oc::windows::tests::wait_for_parent_fixture",
                "--nocapture",
            ])
            .env("ND_PARENT_FIXTURE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let created = birth(child.as_raw_handle()).unwrap();
        assert!(Parent::open(child.id(), created + 1).is_err());
        let parent = Parent::open(child.id(), created).unwrap();
        assert!(parent.alive());
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(!parent.alive());
    }

    #[test]
    fn wait_for_parent_fixture() {
        if std::env::var_os("ND_PARENT_FIXTURE").is_some() {
            let _ = std::io::stdin().read_line(&mut String::new());
        }
    }

    #[test]
    fn incomplete_installation_is_not_ready() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        let files = [
            "openconnect.exe",
            "libopenconnect-5.dll",
            "wintun.dll",
            "vpnc-script-win.js",
        ];
        for file in files {
            assert!(check_installation(&dir).is_err());
            std::fs::write(dir.join(file), b"fixture").unwrap();
        }
        assert!(check_installation(&dir).is_ok());
        std::fs::write(dir.join("wintun.dll"), b"").unwrap();
        assert!(check_installation(&dir).is_err());
        for file in files {
            std::fs::remove_file(dir.join(file)).unwrap();
        }
        std::fs::remove_dir(dir).unwrap();
    }

    // Manual, passive check only. Never accesses the vault, worker or client command.
    #[test]
    #[ignore = "requires an already-running external OpenConnect instance"]
    fn existing_instance_is_detected_without_starting_anything() {
        let status = view(None, None);
        assert!(matches!(
            status.instance,
            Instance::Gui | Instance::Cli | Instance::Both
        ));
        assert_eq!(require_idle(running()), Err(BUSY));
    }
}
