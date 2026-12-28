use super::{
    check_revision, dispatch, gateway,
    platform::{instance, program, running},
    vault, Account, Controller, Plan, Policy, Record, Request, Result, View, NOT_READY,
};
#[cfg(windows)]
use super::{platform::fingerprint, CHANGED};
use tauri::{AppHandle, Manager};

const FAILED: &str = "未能启动 OpenConnect，请核对权限、程序和配置";
const READ_ONLY: &str = "开发服务器仅允许查看，请使用打包版 NetDock 管理连接";

pub(super) fn view(saved: Option<Record>, notice: Option<&'static str>) -> View {
    View {
        instance: instance(),
        installation_error: program().err(),
        policy: saved.as_ref().map(Record::policy).unwrap_or_default(),
        revision: saved.as_ref().map(|r| r.revision.clone()),
        #[cfg(windows)]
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
        // A startup request may still be awaiting authorization. Return its actual outcome.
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
    #[cfg(windows)]
    let mut saved = vault::load()?;
    #[cfg(target_os = "macos")]
    let mut saved = match request {
        Request::Authorize => vault::authorize()?,
        // Updating policy writes the existing credential back atomically.
        Request::Policy { .. } => vault::load()?,
        _ => vault::profile()?,
    };
    match request {
        Request::Status => (),
        #[cfg(target_os = "macos")]
        Request::Authorize => {
            let policy = saved.as_ref().map(Record::policy).unwrap_or_default();
            let mut runtime = state.runtime.lock().map_err(|_| FAILED)?;
            if runtime.phase == super::Phase::Blocked && runtime.owned.is_none() {
                runtime.configure(policy, true);
            }
            *notice = Some("钥匙串已授权");
        }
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
            #[cfg(windows)]
            let fingerprint = fingerprint()?;
            let mut account = Account {
                username,
                password: String::new(),
            };
            if plan.options.remember {
                account = vault::prompt(app, &plan.target, &account.username)?;
            }
            let mut next = Record {
                plan,
                automatic: false,
                maintain: false,
                #[cfg(windows)]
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
            #[cfg(windows)]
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
            *notice = dispatch(saved.as_ref(), false, running, |r| {
                super::lifecycle::launch(app, &state, r, interactive)
            })?;
            if interactive {
                *notice = Some("后台认证中，请留意密码或动态码提示。进度见诊断日志。");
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
