//! The Mac desktop includes Codex inside ChatGPT. Never terminate a running
//! conversation or copy an account session. The official client handles login.
use super::profile;
use crate::singbox;
use serde_json::{json, Value};
use std::{path::PathBuf, process::Command, sync::Mutex};
use tauri::{AppHandle, Manager};

#[derive(Default)]
pub struct Controller(Mutex<()>);

impl Controller {
    pub(crate) fn migrate<T>(&self, run: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let _guard = self.0.try_lock().map_err(|_| "Codex 配置正在更新")?;
        run()
    }
}

pub(super) fn home() -> Result<PathBuf, String> {
    std::env::var_os("CODEX_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".codex")))
        .filter(|p| p.is_absolute())
        .ok_or_else(|| "找不到本机 Codex 目录".into())
}

pub(crate) fn check_takeover(isp_port: u16) -> Result<(), String> {
    let dir = home()?;
    let current = profile::inspect(&dir)?;
    if current.mode == "subscription" {
        if current.backup && current.tool_port == Some(isp_port) {
            return Ok(());
        }
        return Err("请核对公司配置备份和 Codex 工具的 ISP 端口".into());
    }
    profile::preview_subscription(&dir)
}

fn desktop() -> Result<Option<&'static str>, String> {
    let ps = Command::new("/bin/ps")
        .args(["-U", &unsafe { libc::getuid() }.to_string(), "-o", "comm="])
        .output()
        .map_err(|_| "无法核对桌面客户端")?;
    if !ps.status.success() {
        return Err("无法核对桌面客户端".into());
    }
    let paths = String::from_utf8_lossy(&ps.stdout);
    Ok(["ChatGPT", "Codex"].into_iter().find(|name| {
        let prefix = format!("/{name}.app/Contents/MacOS/");
        paths.lines().any(|path| path.contains(&prefix))
    }))
}

pub fn handle(app: &AppHandle, action: &str) -> Result<Value, String> {
    if tauri::is_dev() {
        return Err("请使用打包版 NetDock".into());
    }
    app.state::<Controller>().migrate(|| {
        let dir = home()?;
        let info = profile::inspect(&dir)?;
        let client = desktop()?;
        if matches!(action, "openChatGPT" | "openCodex") && client.is_none() {
            let path = if action == "openChatGPT" { "/Applications/ChatGPT.app" } else { "/Applications/Codex.app" };
            if !Command::new("/usr/bin/open").arg(path).status().is_ok_and(|s|s.success()) {
                return Err("请手动重新打开客户端".into());
            }
        }
        if matches!(action, "view" | "openChatGPT" | "openCodex") {
            return Ok(json!({"mode":info.mode,"backup":info.backup,"running":client.is_some() || action != "view","client":client}));
        }
        if client.is_some() {
            return Err("请保存工作并完全退出 ChatGPT 和 Codex 后再切换。".into());
        }
        let subscription = match (action, info.mode.as_str()) {
            ("subscription", "api") if !info.company_host.is_empty() && info.company_port != 0 => {
                true
            }
            ("api", "subscription") if info.backup && info.provider == "openai" => false,
            _ => return Err("请刷新 Codex 配置并核对公司 API 备份".into()),
        };
        singbox::switch_codex(app, subscription, |port| {
            if desktop()?.is_some() {
                return Err("客户端已重新打开，请先退出".into());
            }
            let target = if subscription {
                profile::Target::Subscription(port)
            } else {
                profile::Target::Api(port)
            };
            profile::switch(&dir, &info.revision, target)
        })?;
        let next = profile::inspect(&dir)?;
        Ok(json!({"mode":next.mode,"backup":next.backup,"running":false}))
    })
}

pub fn shutdown(app: &AppHandle) -> Result<(), &'static str> {
    let controller = app.state::<Controller>();
    let _lock = controller.0.lock().map_err(|_| "Codex 配置操作未完成")?;
    Ok(())
}
