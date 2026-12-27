use super::{Account, Record, Result};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use zeroize::Zeroizing;

const SERVICE: &str = "app.netdock.desktop.openconnect";
const ERROR: &str = "无法访问 NetDock 的 macOS 钥匙串记录";
fn key() -> &'static str {
    #[cfg(test)]
    {
        static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        KEY.get_or_init(|| uuid::Uuid::new_v4().to_string())
    }
    #[cfg(not(test))]
    "profile-v1"
}

pub(super) fn load() -> Result<Option<Record>> {
    match get_generic_password(SERVICE, key()) {
        Ok(data) => {
            let bytes = Zeroizing::new(data);
            let record: Record = serde_json::from_slice(&bytes).map_err(|_| ERROR)?;
            if record.plan.legacy_engine.is_some() || record.account.is_none() {
                return Err(ERROR);
            }
            Ok(Some(record))
        }
        Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
        Err(_) => Err(ERROR),
    }
}

pub(super) fn store(record: &mut Record) -> Result<()> {
    record.arguments(!record.plan.options.remember)?;
    record.revision = uuid::Uuid::new_v4().to_string();
    let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|_| ERROR)?);
    set_generic_password(SERVICE, key(), &bytes).map_err(|_| ERROR)?;
    if !load()?.is_some_and(|saved| saved.revision == record.revision) {
        return Err(ERROR);
    }
    Ok(())
}

pub(super) fn forget() -> Result<()> {
    delete_generic_password(SERVICE, key()).map_err(|_| ERROR)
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
