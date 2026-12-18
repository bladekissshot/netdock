#![cfg_attr(windows, windows_subsystem = "windows")]

mod bindings;
mod network;

use std::sync::Mutex;

use network::{NetworkSampler, NetworkSnapshot};
use serde::Deserialize;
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

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum BindingAction {
    Version,
    Bind,
    Unbind,
}

// Serialize the native picker and all access to the local binding records.
struct BindingAccess(Mutex<()>);

#[tauri::command]
async fn application_binding(
    app: AppHandle,
    id: String,
    action: BindingAction,
) -> Result<Option<String>, &'static str> {
    if !matches!(id.as_str(), "proxy" | "vpn" | "rules") {
        return Err("仅托管应用可以绑定本机安装");
    }
    tauri::async_runtime::spawn_blocking(move || {
        let access = app.state::<BindingAccess>();
        let _lock = access.0.lock().map_err(|_| "安装绑定暂时不可用")?;
        match action {
            BindingAction::Version => bindings::version(&app, &id),
            BindingAction::Bind => bindings::bind(&app, &id),
            BindingAction::Unbind => bindings::unbind(&app, &id).map(|_| None),
        }
    })
    .await
    .map_err(|_| "应用绑定操作中断")?
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_main_window(app)
        }))
        .manage(Mutex::new(NetworkSampler::default()))
        .manage(BindingAccess(Mutex::new(())))
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "显示 NetDock", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let mut tray = TrayIconBuilder::new()
                .tooltip("NetDock")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "quit" => app.exit(0),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let ("main", WindowEvent::CloseRequested { api, .. }) = (window.label(), event) {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            network_snapshot,
            application_binding
        ])
        .run(tauri::generate_context!())
        .expect("NetDock 启动失败");
}
