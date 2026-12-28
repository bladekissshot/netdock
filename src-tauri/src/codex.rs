//! User-initiated provider switching. Only mode and fixed diagnostic strings reach IPC.
#[cfg(target_os = "macos")]
mod apple;
#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod desktop;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) mod profile;
#[cfg(target_os = "macos")]
pub(crate) use apple::check_takeover;
#[cfg(target_os = "macos")]
pub use apple::{handle, shutdown, Controller};
#[cfg(windows)]
mod server;

#[cfg(windows)]
mod controller;
#[cfg(windows)]
pub use controller::{
    busy, cancelled, company_host, handle, in_company_mode, shutdown, Controller,
};

#[cfg(not(any(windows, target_os = "macos")))]
#[derive(Default)]
pub struct Controller;
#[cfg(not(any(windows, target_os = "macos")))]
pub fn handle(_: &tauri::AppHandle, _: &str) -> Result<serde_json::Value, String> {
    Err("Codex 配置托管目前仅支持 Windows 桌面端".into())
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn shutdown(_: &tauri::AppHandle) -> Result<(), &'static str> {
    Ok(())
}
