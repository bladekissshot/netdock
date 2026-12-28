mod model;
#[cfg(target_os = "macos")]
mod proxifier;
pub use model::*;
#[cfg(not(any(windows, target_os = "macos")))]
use {serde_json::Value, tauri::AppHandle};

#[cfg(any(windows, target_os = "macos"))]
mod fallback;
#[cfg(target_os = "macos")]
pub(crate) mod mac_dns;
#[cfg(any(windows, target_os = "macos"))]
mod import;
#[cfg(windows)]
mod ipv6;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) mod migration;
#[cfg(any(windows, target_os = "macos"))]
mod web;
#[cfg(windows)]
pub(crate) use ipv6::worker as ipv6_worker;
#[cfg(any(windows, target_os = "macos"))]
mod manage;
#[cfg(target_os = "macos")]
pub(crate) use manage::switch_codex;
#[cfg(target_os = "macos")]
pub(crate) fn check_takeover() -> Result<u16, String> {
    let dir = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("缺少用户目录")?)
        .join("Library/Application Support/app.netdock.desktop/singbox");
    let (source, mut plan) = storage::load(&dir)?;
    plan.tun = true;
    for subscription in [false, true] {
        manage::mac_codex_apps(&mut plan, subscription);
        let cfg = manage::compile(&source, &plan)?;
        fallback::check(&storage::exe(&dir), &cfg, &plan)?;
    }
    Ok(plan.isp_port)
}

#[cfg(any(windows, target_os = "macos"))]
mod office;
#[cfg(target_os = "macos")]
#[path = "singbox/mac_runtime.rs"]
pub(crate) mod runtime;
#[cfg(windows)]
pub(crate) mod runtime;
#[cfg(any(windows, target_os = "macos"))]
mod startup;
#[cfg(any(windows, target_os = "macos"))]
mod steam;
#[cfg(any(windows, target_os = "macos"))]
mod storage;
#[cfg(any(windows, target_os = "macos"))]
mod subscriptions;
#[cfg(target_os = "macos")]
#[path = "singbox/mac_system.rs"]
mod system;
#[cfg(target_os = "macos")]
pub(crate) use system::{managed_tun_index, native_proxy};
#[cfg(windows)]
mod system;
#[cfg(any(windows, target_os = "macos"))]
pub use manage::{choose_app, handle, monitor, shutdown, Controller};
#[cfg(windows)]
pub(crate) use manage::{codex_route, with_codex_route, CodexRoute};

// The desktop always uses the full managed TUN. The separate mock executable
// compiles its own narrower, on-link-only adapter policy.
#[cfg(windows)]
fn valid_tun(inlet: &serde_json::Value) -> bool {
    inlet["auto_route"] == true && inlet["strict_route"] == false
}

#[cfg(not(any(windows, target_os = "macos")))]
#[derive(Default)]
pub struct Controller;
#[cfg(not(any(windows, target_os = "macos")))]
pub fn handle(_: &AppHandle, _: &str, _: Option<Plan>, _: Option<Value>) -> Result<Value, String> {
    Err("此平台暂不支持 sing-box 托管".into())
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn choose_app(_: &AppHandle) -> Result<Option<String>, String> {
    Err("此平台暂不支持 sing-box 托管".into())
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn shutdown(_: &AppHandle) -> Result<(), &'static str> {
    Ok(())
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn monitor(_: AppHandle) {}
