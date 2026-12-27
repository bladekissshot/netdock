//! A password-encrypted transfer, never a general filesystem IPC.
pub(crate) mod archive;
mod company;
pub(crate) mod files;

use crate::{singbox::migration as proxy, BindingAccess};
#[cfg(windows)]
use archive::Entries;
use archive::{INVALID, LIMIT};
use files::{read, Changes};
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use std::path::Path;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

pub(crate) type Result<T> = std::result::Result<T, String>;
#[cfg(windows)]
const IO: &str = "无法保存迁移包，请使用本地磁盘上的新文件名";
const MAC: bool = cfg!(target_os = "macos");

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Options {
    export: bool,
    proxy: bool,
    codex: bool,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    mac_only: bool,
}

#[cfg(windows)]
fn export(
    app: &AppHandle,
    path: &Path,
    dir: &Path,
    selection: &Options,
    password: &str,
) -> Result<String> {
    use std::io::Write;
    let parent = path.parent().ok_or(IO)?;
    files::check_local_dir(parent)?;
    if path.try_exists().map_err(|_| IO)?
        || !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("netdock"))
        || path
            .file_name()
            .is_none_or(|s| s.to_string_lossy().contains(':'))
    {
        return Err(IO.into());
    }
    let mut entries = Entries::new();
    let mut notes = Vec::new();
    app.state::<crate::codex::Controller>().migrate(|| {
        if selection.proxy {
            let result = app
                .state::<crate::singbox::Controller>()
                .migrate(false, || {
                    proxy::export(dir, &mut entries, !selection.mac_only)
                })?;
            notes.push(result.unwrap_or_else(|| "未找到 sing-box 配置，已跳过".into()));
        }
        if selection.codex {
            company::export(&company::home()?, &mut entries)?;
            notes.push(
                if entries.contains_key("api.toml") {
                    "已包含 Codex 公司 API"
                } else {
                    "未找到公司 API，已跳过"
                }
                .into(),
            );
        }
        Ok(())
    })?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| IO)?;
    archive::seal(&entries, password, &mut tmp)?;
    tmp.flush()
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| IO)?;
    if archive::open(read(tmp.path(), LIMIT)?, password)? != entries {
        return Err("导出校验未通过".into());
    }
    tmp.persist_noclobber(path).map_err(|_| IO)?;
    Ok(format!(
        "已导出并核验 {}。\n{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        notes.join("\n")
    ))
}

fn import(
    app: &AppHandle,
    path: &Path,
    dir: &Path,
    selection: &Options,
    password: &str,
) -> Result<String> {
    let mut entries = archive::open(read(path, LIMIT)?, password)?;
    let mut changes = Changes::default();
    let mut notes = Vec::new();
    let has_proxy = selection.proxy && proxy::present(&entries);
    let has_api = selection.codex && entries.contains_key("api.toml");
    if !has_proxy && !has_api {
        return Err("迁移包中没有所选配置".into());
    }
    if has_proxy {
        notes.push(proxy::prepare(dir, &mut entries, &mut changes, MAC)?);
    } else if selection.proxy {
        notes.push("包中没有 sing-box，已跳过".into());
    }
    // Show the company hostname in the native confirmation only.
    let api_preview = if has_api {
        Some(company::prepare(
            &company::home()?,
            &mut entries,
            &mut changes,
            MAC,
        )?)
    } else {
        if selection.codex {
            notes.push("包中没有 Codex 公司 API，已跳过".into());
        }
        None
    };
    if selection.proxy && selection.codex && !entries.is_empty() {
        return Err(INVALID.into());
    }
    let replacements = changes.replacements();
    let message = format!(
        "{}\n\n将替换 {replacements} 个文件，原文件保留为同目录的 .bak 备份。仅导入自己生成的可信迁移包。继续吗？",
        notes.iter().chain(&api_preview).map(String::as_str).collect::<Vec<_>>().join("\n")
    );
    let window = app.get_webview_window("main").ok_or(INVALID)?;
    if MessageDialog::new()
        .set_parent(&window)
        .set_title("确认导入 NetDock 配置")
        .set_level(MessageLevel::Warning)
        .set_description(message)
        .set_buttons(MessageButtons::OkCancel)
        .show()
        != MessageDialogResult::Ok
    {
        return Ok("已取消，未更改配置。".into());
    }
    let apply = || {
        if app
            .state::<crate::oc::Controller>()
            .exiting
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err("正在退出，请下次启动后重试".into());
        }
        if has_proxy {
            app.state::<crate::singbox::Controller>().migrate(true, || {
                if dir
                    .join("system-proxy.restore.json")
                    .try_exists()
                    .map_err(|_| INVALID)?
                {
                    return Err("上一次系统代理尚未恢复，请先检查代理状态".into());
                }
                changes.commit(|| proxy::verify(dir))
            })
        } else {
            changes.commit(|| Ok(()))
        }
    };
    #[cfg(windows)]
    app.state::<crate::codex::Controller>().migrate(apply)?;
    #[cfg(target_os = "macos")]
    apply()?;
    if MAC && has_proxy {
        notes.push("已通过随包内核校验。请在 sing-box 面板核对端口和线路后手动启动。".into());
    }
    if has_api {
        notes.push(
            if MAC {
                "已合并公司 API，重新打开 Codex 后生效。"
            } else {
                "已保存公司 API，请在 Codex 面板手动切换。"
            }
            .into(),
        );
    }
    Ok(format!(
        "导入完成，已备份 {replacements} 个原文件。\n{}",
        notes.join("\n")
    ))
}

pub(crate) fn run(app: AppHandle, options: Options, password: Zeroizing<String>) -> Result<String> {
    if tauri::is_dev() {
        return Err("请使用打包版 NetDock 迁移配置".into());
    }
    if !options.proxy && !options.codex {
        return Err("至少选择一项配置".into());
    }
    if password.trim().chars().count() < 12 || password.len() > 512 {
        return Err("迁移密码需至少 12 个字符，最多 512 字节".into());
    }
    let access = app.state::<BindingAccess>();
    let _guard = access.0.try_lock().map_err(|_| "请先完成其他文件操作")?;
    let window = app.get_webview_window("main").ok_or(INVALID)?;
    let dialog = FileDialog::new()
        .set_parent(&window)
        .add_filter("NetDock 加密迁移包", &["netdock"]);
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|_| INVALID)?
        .join("singbox");
    if options.export {
        #[cfg(windows)]
        {
            let name = format!("NetDock-{}.netdock", &uuid::Uuid::new_v4().to_string()[..8]);
            let Some(file) = dialog
                .set_title("导出配置 · 使用新文件名")
                .set_file_name(name)
                .save_file()
            else {
                return Ok("已取消导出。".into());
            };
            return export(&app, &file, &dir, &options, &password);
        }
        #[cfg(not(windows))]
        return Err("目前请从 Windows 导出配置".into());
    }
    let Some(file) = dialog.set_title("导入加密配置").pick_file() else {
        return Ok("已取消导入。".into());
    };
    import(&app, &file, &dir, &options, &password)
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "read-only local migration check with the installed core and saved settings"]
fn local_dry_run() {
    let dir = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("app.netdock.desktop/singbox");
    let mut entries = Entries::new();
    assert!(proxy::export(&dir, &mut entries, true).unwrap().is_some());
    company::export(&company::home().unwrap(), &mut entries).unwrap();
    let password = Zeroizing::new(uuid::Uuid::new_v4().to_string());
    let mut encrypted = Vec::new();
    archive::seal(&entries, &password, &mut encrypted).unwrap();
    let mut decoded = archive::open(Zeroizing::new(encrypted), &password).unwrap();
    assert!(entries == decoded);
    let dest = tempfile::tempdir().unwrap();
    let mut windows = Changes::default();
    proxy::prepare(dest.path(), &mut entries, &mut windows, false).unwrap();
    if entries.contains_key("api.toml") {
        company::prepare(dest.path(), &mut entries, &mut windows, false).unwrap();
    }
    assert!(entries.is_empty());
    let mut mac = Changes::default();
    proxy::prepare(&dir, &mut decoded, &mut mac, true).unwrap();
    if decoded.contains_key("api.toml") {
        company::prepare(dest.path(), &mut decoded, &mut mac, true).unwrap();
    }
    assert!(decoded.is_empty());
    let cfg = serde_json::from_slice(mac.planned(&dir.join("config.json")).unwrap()).unwrap();
    crate::singbox::runtime::check(&dir.join("core/sing-box.exe"), &cfg).unwrap();
}
