//! User-initiated provider switching. Only mode and fixed diagnostic strings reach IPC.
#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod profile;
#[cfg(windows)]
mod server;

#[cfg(windows)]
mod controller;
#[cfg(windows)]
pub use controller::{
    busy, cancelled, company_host, handle, in_company_mode, shutdown, Controller,
};

#[cfg(not(windows))]
#[derive(Default)]
pub struct Controller;
#[cfg(not(windows))]
pub fn handle(_: &tauri::AppHandle, _: &str) -> Result<serde_json::Value, String> {
    Err("Codex 配置托管目前仅支持 Windows 桌面端".into())
}
#[cfg(not(windows))]
pub fn shutdown(_: &tauri::AppHandle) -> Result<(), &'static str> {
    Ok(())
}
