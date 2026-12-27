mod model;
pub use model::*;
#[cfg(not(windows))]
use {serde_json::Value, tauri::AppHandle};

#[cfg(windows)]
mod fallback;
#[cfg(any(windows, target_os = "macos"))]
#[cfg_attr(not(windows), allow(dead_code, unused_imports))]
mod import;
#[cfg(windows)]
mod ipv6;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) mod migration;
#[cfg(any(windows, target_os = "macos"))]
mod web;
#[cfg(windows)]
pub(crate) use ipv6::worker as ipv6_worker;
#[cfg(windows)]
mod manage;
#[cfg(windows)]
mod office;
#[cfg(windows)]
pub(crate) mod runtime;
#[cfg(windows)]
mod startup;
#[cfg(windows)]
mod steam;
#[cfg(windows)]
mod storage;
#[cfg(windows)]
mod subscriptions;
#[cfg(windows)]
mod system;
#[cfg(windows)]
pub use manage::{choose_app, handle, monitor, shutdown, Controller};
#[cfg(windows)]
pub(crate) use manage::{codex_route, with_codex_route, CodexRoute};

// The desktop always uses the full managed TUN. The separate mock executable
// compiles its own narrower, on-link-only adapter policy.
#[cfg(windows)]
fn valid_tun(inlet: &serde_json::Value) -> bool {
    inlet["auto_route"] == true && inlet["strict_route"] == false
}

#[cfg(not(windows))]
#[derive(Default)]
pub struct Controller;
#[cfg(not(windows))]
pub fn handle(_: &AppHandle, _: &str, _: Option<Plan>, _: Option<Value>) -> Result<Value, String> {
    Err("仅支持 Windows 桌面端".into())
}
#[cfg(not(windows))]
pub fn choose_app(_: &AppHandle) -> Result<Option<String>, String> {
    Err("仅支持 Windows 桌面端".into())
}
#[cfg(not(windows))]
pub fn shutdown(_: &AppHandle) -> Result<(), &'static str> {
    Ok(())
}
#[cfg(not(windows))]
pub fn monitor(_: AppHandle) {}
