use super::{Account, Record, Result};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use std::sync::Mutex;
use zeroize::Zeroizing;

const SERVICE: &str = "app.netdock.desktop.openconnect";
pub(super) const LOCKED: &str = "登录钥匙串暂不可用，等待解锁";
const ERROR: &str = "无法访问 NetDock 的 macOS 钥匙串记录";
fn key() -> &'static str {
    #[cfg(test)]
    {
        static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            std::env::var("NETDOCK_TEST_KEY")
                .ok()
                .and_then(|id| uuid::Uuid::parse_str(&id).ok())
                .unwrap_or_else(uuid::Uuid::new_v4)
                .to_string()
        })
    }
    #[cfg(not(test))]
    "profile-v1"
}

pub(super) const ACCESS: &str = "钥匙串需要授权，请点击「授权钥匙串」并选择「始终允许」。";

// A single app owns the profile. Keep the non-secret fields in memory for
// navigation, polling and scheduling. The login password stays in Keychain.
static PROFILE: Mutex<Option<Record>> = Mutex::new(None);

fn metadata(record: &Record) -> Record {
    Record {
        plan: record.plan.clone(),
        account: record.account.as_ref().map(|a| Account {
            username: a.username.clone(),
            password: String::new(),
        }),
        automatic: record.automatic,
        maintain: record.maintain,
        revision: record.revision.clone(),
    }
}

fn locked() -> bool {
    unsafe extern "C" {
        fn SecKeychainGetStatus(keychain: *const std::ffi::c_void, status: *mut u32) -> i32;
    }
    let mut status = 0;
    // NULL selects the default keychain. kSecUnlockStateStatus is bit 0.
    let result = unsafe { SecKeychainGetStatus(std::ptr::null(), &mut status) };
    result == 0 && status & 1 == 0
}

fn failure(error: security_framework::base::Error) -> &'static str {
    match error.code() {
        -25291 => LOCKED,
        -25308 if locked() => LOCKED,
        -25308 | -25293 | -128 => ACCESS,
        _ => ERROR,
    }
}

// Serialize the scoped Keychain UI setting and restore it on all exits.
// Only the user's explicit Authorize action may display the system dialog.
fn silent<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let _guard = if SecKeychain::user_interaction_allowed().map_err(failure)? {
        Some(SecKeychain::disable_user_interaction().map_err(failure)?)
    } else {
        None
    };
    operation()
}

#[cfg(test)]
static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn read() -> Result<Option<Record>> {
    #[cfg(test)]
    READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let bytes = match get_generic_password(SERVICE, key()) {
        Ok(data) => Zeroizing::new(data),
        Err(e) if e.code() == -25300 => return Ok(None),
        Err(e) => return Err(failure(e)),
    };
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| ERROR)?;
    if record.plan.legacy_engine.is_some() || record.account.is_none() {
        return Err(ERROR);
    }
    Ok(Some(record))
}

// Keep Keychain access on the installed helper's stable code identity.
// This mode is a short-lived child of the desktop running as the login user.
// The privileged launchd process never opens the user's login keychain.
#[path = "keychain/helper.rs"]
mod helper;

pub(super) fn profile() -> Result<Option<Record>> {
    let mut cached = PROFILE.lock().map_err(|_| ERROR)?;
    if cached.is_none() {
        *cached = helper::request(helper::PROFILE, &[])?;
    }
    Ok(cached.as_ref().map(metadata))
}

pub(super) fn authorize() -> Result<Option<Record>> {
    let mut cached = PROFILE.lock().map_err(|_| ERROR)?;
    *cached = helper::request(helper::AUTHORIZE, &[])?;
    Ok(cached.as_ref().map(metadata))
}

pub(super) fn load() -> Result<Option<Record>> {
    let mut cached = PROFILE.lock().map_err(|_| ERROR)?;
    let record = helper::request(helper::LOAD, &[])?;
    *cached = record.as_ref().map(metadata);
    Ok(record)
}

pub(super) fn store(record: &mut Record) -> Result<()> {
    record.arguments(!record.plan.options.remember)?;
    let mut cached = PROFILE.lock().map_err(|_| ERROR)?;
    record.revision = uuid::Uuid::new_v4().to_string();
    let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|_| ERROR)?);
    helper::request(helper::STORE, &bytes)?;
    *cached = Some(metadata(record));
    Ok(())
}

pub(super) fn forget() -> Result<()> {
    let mut cached = PROFILE.lock().map_err(|_| ERROR)?;
    helper::request(helper::FORGET, &[])?;
    *cached = None;
    Ok(())
}

pub(super) use helper::worker;

#[cfg(test)]
pub(super) fn reads() -> usize {
    READS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) fn prompt(_: &tauri::AppHandle, target: &str, user: &str) -> Result<Account> {
    ask(target, user, "保存静态密码到钥匙串，请勿包含动态码")
}

pub(super) fn prompt_once(target: &str, user: &str, code: bool) -> Result<Account> {
    ask(
        target,
        user,
        if code {
            "输入本次动态码"
        } else {
            "输入本次 VPN 静态密码"
        },
    )
}

fn ask(target: &str, user: &str, message: &str) -> Result<Account> {
    let password = crate::bindings::password(&format!("{message}\n{target}"))?;
    let account = Account {
        username: user.to_owned(),
        password,
    };
    account.validate_password()?;
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_mode_is_scoped_even_when_access_is_denied() {
        let _lock = PROFILE.lock().unwrap();
        let before = SecKeychain::user_interaction_allowed().unwrap();
        let result: Result<()> = silent(|| {
            assert!(!SecKeychain::user_interaction_allowed().unwrap());
            Err(ACCESS)
        });
        assert_eq!(result, Err(ACCESS));
        assert_eq!(SecKeychain::user_interaction_allowed().unwrap(), before);
    }
}
