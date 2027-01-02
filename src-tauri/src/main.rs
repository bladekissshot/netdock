#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, target_os = "macos"))]
mod api;
mod bindings;
mod codex;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, target_os = "macos"))]
mod migration;
mod network;
mod oc;
mod singbox;

use std::sync::{atomic::Ordering::SeqCst, Mutex};

use network::{NetworkSampler, NetworkSnapshot};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Manager, State, WindowEvent,
};

#[tauri::command]
async fn network_snapshot(
    sampler: State<'_, Mutex<NetworkSampler>>,
) -> Result<NetworkSnapshot, &'static str> {
    let mut sampler = sampler.lock().map_err(|_| "网络采样不可用")?;
    sampler.snapshot()
}

#[tauri::command]
async fn traffic_stats(app: AppHandle, days: u8) -> Result<serde_json::Value, String> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        if tauri::is_dev() {
            return Err("请使用桌面版查看统计".into());
        }
        tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
            let root = app
                .path()
                .app_local_data_dir()
                .map_err(|_| "数据目录不可用")?;
            let mut v = singbox::usage::read(&root, days, "all", "stats", None)?;
            v["collector"] = singbox::usage_status(&app);
            Ok(v)
        })
        .await
        .map_err(|_| "读取流量统计失败")?
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Err("此平台暂不可用".into())
}

#[tauri::command]
async fn clear_traffic(app: AppHandle) -> Result<(), String> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        if tauri::is_dev() {
            return Err("请使用桌面版管理统计".into());
        }
        tauri::async_runtime::spawn_blocking(move || singbox::clear_usage(&app))
            .await
            .map_err(|_| "未能清空统计")?
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Err("此平台暂不可用".into())
}

#[derive(Default)]
struct Events(Mutex<Vec<serde_json::Value>>);

#[tauri::command]
fn sync_events(events: State<'_, Events>, entries: Vec<serde_json::Value>) {
    if entries.len() <= 200 && entries.iter().all(|e| e.to_string().len() <= 2048) {
        if let Ok(mut old) = events.0.lock() {
            *old = entries;
        }
    }
}

struct BindingAccess(Mutex<()>);

#[tauri::command]
async fn migrate_config(
    app: AppHandle,
    options: serde_json::Value,
    password: String,
) -> Result<String, String> {
    let password = zeroize::Zeroizing::new(password);
    #[cfg(any(windows, target_os = "macos"))]
    {
        let options = serde_json::from_value(options).map_err(|_| "迁移选项不正确")?;
        tauri::async_runtime::spawn_blocking(move || migration::run(app, options, password))
            .await
            .map_err(|_| "迁移中断，请检查本机配置".to_string())?
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, options, password);
        Err("仅支持 Windows 和 macOS".into())
    }
}

#[tauri::command]
async fn codex_manage(app: AppHandle, action: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || codex::handle(&app, &action))
        .await
        .map_err(|_| "Codex 切换操作中断，请核对配置".to_string())?
}

#[tauri::command]
async fn singbox(
    app: AppHandle,
    action: String,
    plan: Option<singbox::Plan>,
    group: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || singbox::handle(&app, &action, plan, group))
        .await
        .map_err(|_| "sing-box 操作中断，请重新查看状态".to_string())?
}

#[tauri::command]
async fn singbox_app_file(app: AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || singbox::choose_app(&app))
        .await
        .map_err(|_| "应用选择中断".to_string())?
}

#[tauri::command]
async fn openconnect_file(app: AppHandle, kind: String) -> oc::Result<Option<String>> {
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, kind);
        Err("此平台不支持证书选择")
    }
    #[cfg(any(windows, target_os = "macos"))]
    tauri::async_runtime::spawn_blocking(move || {
        if tauri::is_dev() {
            return Err("请使用打包版管理证书");
        }
        let (label, filter) = match kind.as_str() {
            "caFile" => ("选择 CA 证书", "CA 证书\0*.pem;*.crt;*.cer;*.der\0\0"),
            "certificate" => (
                "选择客户端证书",
                "客户端证书\0*.pem;*.crt;*.cer;*.der;*.p12;*.pfx\0\0",
            ),
            "keyFile" => ("选择客户端密钥文件", "密钥文件\0*.key;*.pem;*.der\0\0"),
            _ => return Err("不支持该文件类型"),
        };
        let access = app.state::<BindingAccess>();
        let _lock = access.0.try_lock().map_err(|_| "已有文件选择窗口")?;
        let Some(path) = bindings::choose_file(&app, label, filter)? else {
            return Ok(None);
        };
        bindings::check_local_file(&path)?;
        Ok(Some(path.to_str().ok_or("路径编码不受支持")?.to_owned()))
    })
    .await
    .map_err(|_| "选择文件失败")?
}

#[tauri::command]
fn openconnect_output(clear: bool) -> oc::Result<serde_json::Value> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        serde_json::to_value(oc::output(clear)?).map_err(|_| "无法读取 CLI 输出")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = clear;
        Ok(serde_json::json!([]))
    }
}

#[tauri::command]
fn openconnect_report(
    state: State<'_, oc::Controller>,
    clear: bool,
) -> oc::Result<oc::diagnostics::Report> {
    oc::report(&state, clear)
}

#[tauri::command]
async fn openconnect_disconnect(app: AppHandle, session: String) -> oc::Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        oc::disconnect(&app.state::<oc::Controller>(), &session)
    })
    .await
    .map_err(|_| "断开请求未完成")?
}

// Polling never loads a credential or replays a saved action.
#[tauri::command]
async fn openconnect_instance() -> oc::Instance {
    tauri::async_runtime::spawn_blocking(oc::instance)
        .await
        .unwrap_or(oc::Instance::Unknown)
}

#[tauri::command]
async fn openconnect(app: AppHandle, request: oc::Request) -> oc::Result<oc::View> {
    tauri::async_runtime::spawn_blocking(move || oc::handle(&app, request))
        .await
        .map_err(|_| "OpenConnect 操作中断，未重试")?
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn request_exit(app: &AppHandle) {
    let state = app.state::<oc::Controller>();
    if state.exiting.swap(true, SeqCst) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<oc::Controller>();
        match codex::shutdown(&app)
            .and_then(|_| singbox::shutdown(&app))
            .and_then(|_| oc::shutdown(&app))
        {
            Ok(()) => {
                state.finished.store(true, SeqCst);
                #[cfg(any(windows, target_os = "macos"))]
                api::cleanup(&app);
                app.exit(0);
            }
            Err(_) => {
                state.exiting.store(false, SeqCst);
                show_main_window(&app);
            }
        }
    });
}

fn main() {
    #[cfg(any(windows, target_os = "macos"))]
    api::dispatch();
    #[cfg(target_os = "macos")]
    macos::worker();
    #[cfg(windows)]
    oc::worker();
    #[cfg(windows)]
    singbox::runtime::worker();
    #[cfg(windows)]
    singbox::ipv6_worker();
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_main_window(app)
        }))
        .manage(Mutex::new(NetworkSampler::default()))
        .manage(BindingAccess(Mutex::new(())))
        .manage(Events::default())
        .manage(oc::Controller::default())
        .manage(singbox::Controller::default())
        .manage(codex::Controller::default())
        .setup(|app| {
            #[cfg(windows)]
            app.manage(singbox::LinkClient {
                busy: codex::busy,
                cancelled: codex::cancelled,
                protected: || !codex::in_company_mode(),
            });
            singbox::monitor(app.handle().clone());
            #[cfg(any(windows, target_os = "macos"))]
            if !tauri::is_dev() {
                let api_ready = api::start(app.handle()).is_ok();
                app.manage(api::Availability(api_ready));
                singbox::monitor_usage(app.handle().clone());
            }
            let show = MenuItem::with_id(app, "show", "显示 NetDock", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出并断开托管连接", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let mut tray = TrayIconBuilder::new()
                .tooltip("NetDock")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "quit" => request_exit(app),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            #[cfg(any(windows, target_os = "macos"))]
            {
                let handle = app.handle().clone();
                std::thread::Builder::new()
                    .name("oc-reconcile".into())
                    .spawn(move || oc::startup(handle))?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let ("main", WindowEvent::CloseRequested { api, .. }) = (window.label(), event) {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            migrate_config,
            network_snapshot,
            traffic_stats,
            clear_traffic,
            sync_events,
            codex_manage,
            singbox,
            singbox_app_file,
            openconnect_instance,
            openconnect_report,
            openconnect_output,
            openconnect_disconnect,
            openconnect_file,
            openconnect
        ])
        .build(tauri::generate_context!())
        .expect("NetDock 启动失败")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if matches!(event, tauri::RunEvent::Reopen { .. }) {
                show_main_window(app);
            }
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if !app.state::<oc::Controller>().finished.load(SeqCst) {
                    api.prevent_exit();
                    request_exit(app);
                }
            }
        });
}
