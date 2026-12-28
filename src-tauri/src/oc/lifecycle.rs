//! Connection reconciliation runs on the Rust side, including while the webview is hidden.
use super::{
    channel, diagnostics::Event, dispatch, platform, reconcile::Action, vault, Controller,
    Instance, Phase, Policy, Record, Result, BUSY, CHANGED,
};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering::SeqCst,
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Manager};

const STOP_TIMEOUT: Duration = Duration::from_secs(20);
const DIRTY: &str = "无法核对运行标记，自动连接已暂停";
const STOP_ERROR: &str = "未确认托管连接已正常退出，请取消认证弹窗或检查日志后重试";
const BUSY_STATE: &str = "正在处理连接操作，请稍后重试";

// No credentials, configuration or process IDs on disk. A stale marker alone never
// authorizes stopping a process. Only the matching live helper owns its Child handle.
fn directory(app: &AppHandle) -> Result<PathBuf> {
    app.path().app_local_data_dir().map_err(|_| DIRTY)
}
fn mark(dir: &Path, id: u64) -> Result<()> {
    fs::create_dir_all(dir).map_err(|_| DIRTY)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join("oc-run.pending"))
        .map_err(|_| DIRTY)?;
    write!(file, "{id}")
        .and_then(|_| file.sync_all())
        .map_err(|_| DIRTY)
}
fn previous(dir: &Path) -> Result<Option<u64>> {
    match fs::read_to_string(dir.join("oc-run.pending")) {
        Ok(text) => Ok(Some(text.parse().unwrap_or(0))), // torn write: not proof of ownership
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(DIRTY),
    }
}
fn clear(dir: &Path) -> Result<()> {
    match fs::remove_file(dir.join("oc-run.pending")) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(DIRTY),
        _ => Ok(()),
    }
}

fn drain(bus: &channel::Channel, id: u64, deadline: Instant) -> Result<()> {
    if bus.current() == Some(id) {
        bus.stop(&id.to_string())?;
    }
    wait_for_stop(deadline, platform::host_present, platform::instance, || {
        bus.stop_failed(id)
    })?;
    bus.clear_stale(id);
    Ok(())
}

fn wait_for_stop(
    deadline: Instant,
    host: impl Fn() -> Result<bool>,
    actual: impl Fn() -> Instance,
    failed: impl Fn() -> bool,
) -> Result<()> {
    loop {
        if !host()? {
            // The supervisor may have crashed. Never treat an unidentified surviving CLI
            // as proof of successful shutdown or send it any signals.
            if matches!(actual(), Instance::Cli | Instance::Both | Instance::Unknown) {
                return Err(STOP_ERROR);
            }
            return Ok(());
        }
        if failed() || Instant::now() >= deadline {
            return Err(STOP_ERROR);
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn preflight(dir: &Path, bus: &channel::Channel) -> Result<()> {
    bus.push(Event::Preflight);
    recover(
        dir,
        bus.current(),
        platform::host_present,
        |id| {
            bus.revoke(id);
            drain(bus, id, Instant::now() + STOP_TIMEOUT)
        },
        || {
            cfg!(windows)
                && platform::instance() == Instance::Idle
                && crate::network::vpn_active() != Some(false)
        },
        |event| bus.push(event),
    )?;
    if bus.current().is_some() || platform::host_present()? {
        return Err(BUSY);
    }
    Ok(())
}

fn recover(
    dir: &Path,
    current: Option<u64>,
    host: impl FnOnce() -> Result<bool>,
    stop: impl FnOnce(u64) -> Result<()>,
    residual: impl FnOnce() -> bool,
    log: impl Fn(Event),
) -> Result<()> {
    if let Some(id) = previous(dir)? {
        log(Event::Recovery);
        if id != 0 && current == Some(id) {
            stop(id)?;
        } else if host()? || current.is_some() {
            return Err(BUSY);
        }
        clear(dir)?;
        log(Event::Cleaned);
        // A live VPN adapter with no client after a crash may be stale or another
        // tool's. Never erase its routes/DNS or start a second tunnel automatically.
        if residual() {
            return Err("异常退出后仍有 VPN 网卡或状态未知，请核对后手动连接");
        }
    }
    Ok(())
}

pub(super) fn launch(
    app: &AppHandle,
    state: &Controller,
    record: &Record,
    interactive: bool,
) -> Result<()> {
    #[cfg(windows)]
    {
        record.arguments(interactive)?;
        if platform::fingerprint()? != record.fingerprint {
            return Err(CHANGED);
        }
    }
    let bus = channel::open()?;
    if state.exiting.load(SeqCst) || bus.current().is_some() || platform::host_present()? {
        return Err(BUSY);
    }
    let dir = directory(app)?;
    let id = (uuid::Uuid::new_v4().as_u128() as u64).max(1);
    mark(&dir, id)?;
    state.runtime.lock().map_err(|_| BUSY_STATE)?.phase = Phase::Starting;
    state.launch.store(id, SeqCst);
    bus.permit(id);
    let result = if state.exiting.load(SeqCst) {
        Err(BUSY)
    } else {
        platform::request_launch(record, interactive, id)
    };
    let mut runtime = state.runtime.lock().map_err(|_| BUSY_STATE)?;
    if result.is_ok() && bus.current() == Some(id) && !state.exiting.load(SeqCst) {
        runtime.launched(id, Instant::now());
        return Ok(());
    }
    bus.revoke(id);
    runtime.launch_failed(Instant::now());
    bus.push(if runtime.phase == Phase::Backoff {
        Event::Backoff
    } else {
        Event::Blocked
    });
    if !platform::host_present()? {
        bus.clear_stale(id);
        clear(&dir)?;
    }
    result.and(Err("后台未确认本次连接，自动操作已暂停"))
}

pub fn disconnect(state: &Controller, session: &str) -> Result<()> {
    if tauri::is_dev() || state.exiting.load(SeqCst) {
        return Err(BUSY_STATE);
    }
    let _gate = state.notice.try_lock().map_err(|_| BUSY_STATE)?;
    let mut runtime = state.runtime.lock().map_err(|_| BUSY_STATE)?;
    let bus = channel::open()?;
    let id = runtime.owned.ok_or(CHANGED)?;
    if session != id.to_string()
        || bus.current() != Some(id)
        || platform::instance() != Instance::Cli
    {
        return Err(CHANGED);
    }
    if runtime.phase == Phase::Stopping {
        return Ok(());
    }
    runtime.pause();
    if runtime.observe(Instant::now(), Instance::Cli, Some(id), false) == Action::Stop(id) {
        bus.stop(session)?;
        bus.push(Event::Paused);
    }
    Ok(())
}

fn tick(app: &AppHandle, state: &Controller, bus: &'static channel::Channel) -> Result<()> {
    let Ok(mut notice) = state.notice.try_lock() else {
        return Ok(());
    };
    if state.exiting.load(SeqCst) {
        return Ok(());
    }
    let mut runtime = state.runtime.lock().map_err(|_| BUSY_STATE)?;
    let (actual, pid) = platform::observation();
    let session = bus.current();
    state
        .reachability
        .observe(pid.map(|pid| (pid, session)), directory(app).ok(), bus);
    let owned = runtime.owned;
    let before = runtime.phase;
    if let Some(id) = owned {
        if platform::host_present()? {
            if bus.stop_failed(id) {
                runtime.phase = Phase::StopFailed;
            }
            return Ok(());
        }
        if session == Some(id) {
            // Host lock vanished without the normal completion signal. Never
            // redial over a possible orphan or signal the surviving CLI by name.
            bus.clear_stale(id);
            bus.push(Event::Blocked);
            runtime.block();
        }
        clear(&directory(app)?)?;
        *notice = None;
    } else if let Some(pending_id) = previous(&directory(app)?)? {
        // Recover a supervisor that finished after an earlier timeout.
        if platform::host_present()? {
            return Ok(());
        }
        if session == Some(pending_id) {
            bus.clear_stale(pending_id);
        }
        clear(&directory(app)?)?;
        bus.push(Event::Cleaned);
    }
    let recoverable = owned.is_some_and(|id| bus.recoverable(id));
    let action = runtime.observe(Instant::now(), actual, bus.current(), recoverable);
    let wanted = runtime.policy;
    if before != runtime.phase {
        match runtime.phase {
            Phase::Backoff => bus.push(Event::Backoff),
            Phase::Blocked => bus.push(Event::Blocked),
            Phase::External => bus.push(Event::Skipped),
            _ => (),
        }
    }
    if action != Action::Launch {
        return Ok(());
    }
    drop(runtime);
    #[cfg(windows)]
    if crate::network::vpn_active() != Some(false) {
        return Err("已有活动 VPN 网卡或状态未知，自动连接已暂停，请核对后手动连接");
    }
    // Re-read only when there is an actual launch, never on each polling tick.
    let saved = vault::profile()?.ok_or(CHANGED)?;
    if saved.policy() != wanted || wanted == Policy::Manual {
        return Err(CHANGED);
    }
    *notice = dispatch(Some(&saved), true, platform::running, |r| {
        launch(app, state, r, false)
    })?;
    super::controller::minimize_if_requested(app, Some(&saved));
    Ok(())
}

pub fn startup(app: AppHandle) {
    if tauri::is_dev() {
        return;
    }
    let state = app.state::<Controller>();
    let Ok(bus) = channel::open() else {
        return;
    };
    loop {
        let Ok(mut notice) = state.notice.lock() else {
            return;
        };
        if state.exiting.load(SeqCst) {
            return;
        }
        let saved = vault::profile();
        #[cfg(target_os = "macos")]
        if matches!(saved, Err(vault::LOCKED)) {
            *notice = Some(vault::LOCKED);
            drop(notice);
            thread::sleep(Duration::from_secs(5));
            continue;
        }
        *notice = None;
        let result = directory(&app).and_then(|dir| preflight(&dir, bus));
        let Ok(mut runtime) = state.runtime.lock() else {
            return;
        };
        runtime.configure(
            saved
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .map(Record::policy)
                .unwrap_or_default(),
            true,
        );
        if let Err(reason) = result.and(saved) {
            runtime.block();
            *notice = Some(reason);
            bus.push(Event::Blocked);
        }
        break;
    }
    #[cfg(target_os = "macos")]
    let mut recovery_sent = None;
    loop {
        if state.finished.load(SeqCst) {
            return;
        }
        if let Err(reason) = tick(&app, &state, bus) {
            if let Ok(mut runtime) = state.runtime.lock() {
                if !matches!(runtime.phase, Phase::Blocked | Phase::Backoff) {
                    bus.push(Event::StartFailed);
                    runtime.launch_failed(Instant::now());
                }
            }
            if let Ok(mut notice) = state.notice.try_lock() {
                *notice = Some(reason);
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(id) = bus.current() {
            // One recovery per failed probe round, only on our own live session.
            if state.reachability.status(Some(id)) != super::reachability::Status::Unreachable {
                recovery_sent = None;
            } else if recovery_sent != Some(id)
                && state.runtime.lock().is_ok_and(|runtime| {
                    runtime.phase == Phase::Managed && runtime.policy == Policy::Maintain
                })
            {
                bus.request_reconnect(id);
                recovery_sent = Some(id);
            }
        }
        thread::sleep(Duration::from_secs(3));
    }
}

pub fn shutdown(app: &AppHandle) -> Result<()> {
    if tauri::is_dev() {
        return Ok(());
    }
    let state = app.state::<Controller>();
    let bus = channel::open()?;
    bus.push(Event::ShuttingDown);
    let launch_id = state.launch.load(SeqCst);
    if launch_id != 0 {
        bus.revoke(launch_id);
    }
    let result = (|| {
        let deadline = Instant::now() + STOP_TIMEOUT;
        let _gate = loop {
            if let Ok(guard) = state.notice.try_lock() {
                break guard;
            }
            if Instant::now() >= deadline {
                return Err(STOP_ERROR);
            }
            thread::sleep(Duration::from_millis(100));
        };
        let dir = directory(app)?;
        let mut runtime = state.runtime.lock().map_err(|_| BUSY_STATE)?;
        runtime.pause();
        runtime.phase = Phase::Stopping;
        let owned = runtime.owned;
        drop(runtime);
        if let Some(id) = match owned {
            Some(id) => Some(id),
            None => previous(&dir)?.filter(|&id| id != 0 && id == state.launch.load(SeqCst)),
        } {
            if owned == Some(id) || bus.current() == Some(id) || platform::host_present()? {
                if bus.current().is_some_and(|current| current != id) {
                    return Err(STOP_ERROR);
                }
                drain(bus, id, deadline)?;
            }
            clear(&dir)?;
        }
        Ok(())
    })();
    if result.is_err() {
        bus.push(Event::ShutdownFailed);
        if let Ok(mut runtime) = state.runtime.lock() {
            runtime.pause();
            runtime.phase = Phase::StopFailed;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shutdown_requires_observed_cleanup_not_just_a_sent_request() {
        let deadline = Instant::now();
        assert!(wait_for_stop(deadline, || Ok(true), || Instance::Idle, || false).is_err());
        assert!(wait_for_stop(deadline, || Err("unknown"), || Instance::Idle, || false).is_err());
        assert!(wait_for_stop(deadline, || Ok(false), || Instance::Cli, || false).is_err());
        assert!(wait_for_stop(deadline, || Ok(false), || Instance::Unknown, || false).is_err());
        assert!(wait_for_stop(deadline, || Ok(false), || Instance::Idle, || false).is_ok());
        assert!(wait_for_stop(deadline, || Ok(false), || Instance::Gui, || false).is_ok());
    }

    #[test]
    fn interrupted_run_only_drains_a_matching_owner_and_rechecks_network() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        mark(&dir, 123).unwrap();
        assert_eq!(
            recover(&dir, Some(456), || Ok(true), |_| panic!(), || false, |_| {}),
            Err(BUSY)
        );
        assert_eq!(previous(&dir), Ok(Some(123)));
        assert_eq!(
            recover(
                &dir,
                Some(123),
                || unreachable!(),
                |_| Err(STOP_ERROR),
                || false,
                |_| {}
            ),
            Err(STOP_ERROR)
        );
        assert_eq!(previous(&dir), Ok(Some(123)));
        recover(
            &dir,
            Some(123),
            || unreachable!(),
            |id| {
                assert_eq!(id, 123);
                Ok(())
            },
            || false,
            |_| {},
        )
        .unwrap();
        assert_eq!(previous(&dir), Ok(None));
        mark(&dir, 124).unwrap();
        assert!(recover(&dir, None, || Ok(false), |_| panic!(), || true, |_| {}).is_err());
        assert_eq!(previous(&dir), Ok(None));
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn dirty_marker_survives_restart_and_torn_write_never_identifies_a_session() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        assert_eq!(previous(&dir), Ok(None));
        mark(&dir, 42).unwrap();
        assert_eq!(previous(&dir), Ok(Some(42)));
        assert!(mark(&dir, 43).is_err());
        fs::write(dir.join("oc-run.pending"), b"invalid").unwrap();
        assert_eq!(previous(&dir), Ok(Some(0)));
        clear(&dir).unwrap();
        clear(&dir).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
