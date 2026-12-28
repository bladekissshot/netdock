//! A single atomic, per-user Windows Credential Manager entry. Never enumerate or
//! import other applications' credentials, and never send the password to WebView.
use super::{Account, Record, Result};
use std::ptr::{null, null_mut};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GetLastError, ERROR_CANCELLED, ERROR_NOT_FOUND, HWND},
        Security::Credentials::*,
    },
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(test))]
fn target() -> *const u16 {
    w!("NetDock/OpenConnect/v1")
}

// Test binaries can never address the production profile. One unique synthetic entry per run.
#[cfg(test)]
fn target() -> *const u16 {
    static TEST_TARGET: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    TEST_TARGET
        .get_or_init(|| {
            format!("NetDock/Test/{}\0", uuid::Uuid::new_v4())
                .encode_utf16()
                .collect()
        })
        .as_ptr()
}
const ERROR: &str = "无法访问 NetDock 的 Windows 凭据记录，未使用明文存储";

fn decode(blob: &[u8]) -> Result<Option<Record>> {
    let record: Record = serde_json::from_slice(blob).map_err(|_| ERROR)?;
    // Ignore the retired GUI entry without migrating or deleting it on startup.
    match record.plan.legacy_engine.as_deref() {
        Some("gui") => Ok(None),
        Some("cli") | None if record.account.is_some() => Ok(Some(record)),
        _ => Err(ERROR),
    }
}

pub(super) use load as profile;

pub(super) fn load() -> Result<Option<Record>> {
    let mut ptr = null_mut();
    // SAFETY: fixed NUL-terminated target; CredRead owns the returned allocation.
    unsafe {
        if CredReadW(target(), CRED_TYPE_GENERIC, 0, &mut ptr) == 0 {
            return if GetLastError() == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(ERROR)
            };
        }
        let credential = &*ptr;
        let len = credential.CredentialBlobSize as usize;
        let result = if len == 0 || credential.CredentialBlob.is_null() {
            Err(ERROR)
        } else {
            let blob = std::slice::from_raw_parts_mut(credential.CredentialBlob, len);
            let parsed = decode(blob);
            blob.zeroize();
            parsed
        };
        CredFree(ptr.cast());
        result
    }
}

#[cfg(test)]
#[test]
fn legacy_gui_authorization_cannot_be_reused_for_cli() {
    let blob = serde_json::json!({ "plan": { "engine":"gui", "target":"Office", "group":"" },
        "account": null, "automatic": true, "revision": "previous", "fingerprint": (vec![0;32]) });
    assert!(decode(&serde_json::to_vec(&blob).unwrap())
        .unwrap()
        .is_none());
}

pub(super) fn store(record: &mut Record) -> Result<()> {
    record.arguments(!record.plan.options.remember)?;
    record.revision = uuid::Uuid::new_v4().to_string();
    let mut blob = Zeroizing::new(Vec::with_capacity(CRED_MAX_CREDENTIAL_BLOB_SIZE as usize));
    serde_json::to_writer(&mut *blob, record).map_err(|_| ERROR)?;
    if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        return Err("连接方案超出系统凭据存储长度限制");
    }
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target().cast_mut(),
        UserName: w!("NetDock").cast_mut(),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // SAFETY: CredWrite copies the input buffers synchronously, without taking ownership.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(ERROR);
    }
    if !load()?.is_some_and(|saved| saved.revision == record.revision) {
        return Err(ERROR);
    }
    Ok(())
}

pub(super) fn forget() -> Result<()> {
    // SAFETY: only the NetDock-specific fixed target is removed.
    if unsafe { CredDeleteW(target(), CRED_TYPE_GENERIC, 0) } == 0 {
        return Err(ERROR);
    }
    Ok(())
}

pub(super) fn prompt(app: &tauri::AppHandle, target: &str, user: &str) -> Result<Account> {
    use tauri::Manager;
    let window = app.get_webview_window("main").ok_or(ERROR)?;
    let owner = window.hwnd().map_err(|_| ERROR)?.0;
    ask(
        owner,
        target,
        user,
        "仅保存静态密码至 Windows 凭据管理器。请勿输入动态验证码。",
    )
}

pub(super) fn prompt_once(target: &str, user: &str, code: bool) -> Result<Account> {
    let message = if code {
        "请输入本次动态码（不是静态密码），不会保存。"
    } else {
        "请输入本次 VPN 静态密码，不会保存。若需动态码会再次提示。"
    };
    ask(null_mut(), target, user, message)
}

fn ask(owner: HWND, target: &str, user: &str, purpose: &str) -> Result<Account> {
    if user.trim().is_empty()
        || user.encode_utf16().count() > 256
        || user.chars().any(char::is_control)
    {
        return Err("请检查用户名");
    }
    let message: Vec<_> = format!("网关：{target}。{purpose}\0")
        .encode_utf16()
        .collect();
    let ui = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        hwndParent: owner,
        pszMessageText: message.as_ptr(),
        pszCaptionText: w!("NetDock · OpenConnect"),
        ..Default::default()
    };
    let mut username = Zeroizing::new(vec![0u16; CREDUI_MAX_USERNAME_LENGTH as usize + 1]);
    for (slot, ch) in username.iter_mut().zip(user.encode_utf16()) {
        *slot = ch;
    }
    let mut password = Zeroizing::new(vec![0u16; 257]);
    let mut save = 0;
    // SAFETY: all buffers remain valid until the synchronous system prompt closes.
    let result = unsafe {
        CredUIPromptForCredentialsW(
            &ui,
            w!("NetDock OpenConnect"),
            null(),
            0,
            username.as_mut_ptr(),
            username.len() as u32,
            password.as_mut_ptr(),
            password.len() as u32,
            &mut save,
            CREDUI_FLAGS_GENERIC_CREDENTIALS
                | CREDUI_FLAGS_ALWAYS_SHOW_UI
                | CREDUI_FLAGS_KEEP_USERNAME
                | CREDUI_FLAGS_DO_NOT_PERSIST,
        )
    };
    if result == ERROR_CANCELLED {
        return Err("已取消，原方案未更改");
    }
    if result != 0 {
        return Err("系统凭据对话框不可用");
    }
    let decode = |buf: &[u16]| {
        let end = buf.iter().position(|&ch| ch == 0).ok_or(ERROR)?;
        String::from_utf16(&buf[..end]).map_err(|_| ERROR)
    };
    if decode(&username)? != user {
        return Err("用户名与方案不一致，请返回设置确认");
    }
    Ok(Account {
        username: user.to_owned(),
        password: decode(&password)?,
    })
}
