//! A single NetDock-owned connection plan. No import of GUI secrets or sessions.
#[cfg(any(windows, target_os = "macos"))]
mod background;
#[cfg(any(windows, target_os = "macos"))]
mod channel;
#[cfg(any(windows, target_os = "macos"))]
pub mod console;
pub mod diagnostics;
#[cfg(any(windows, target_os = "macos"))]
mod lifecycle;
mod options;
#[cfg(any(windows, target_os = "macos"))]
mod reachability;
mod reconcile;
use options::{gateway, Options};
pub use reconcile::{Phase, Policy};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use zeroize::Zeroize;

#[cfg(any(windows, target_os = "macos"))]
mod controller;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "macos")]
#[path = "oc/keychain.rs"]
mod vault;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;
#[cfg(windows)]
mod vault;
#[cfg(windows)]
mod windows;

pub type Result<T> = std::result::Result<T, &'static str>;
const BUSY: &str = "已有 OpenConnect 实例，已保护现有连接，不会重复启动";
const CHANGED: &str = "连接方案或程序已变更，请刷新后重新确认";
const NOT_READY: &str = "请先保存 OpenConnect 连接方案";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    // Only read the old discriminator to reject retired profiles; never expose it via IPC.
    #[serde(default, skip_serializing, rename = "engine")]
    legacy_engine: Option<String>,
    target: String,
    group: String,
    #[serde(default)]
    options: Options,
}

impl Plan {
    fn validate(&self) -> Result<()> {
        if gateway(&self.target)? != self.target
            || self.group.chars().any(char::is_control)
            || self.group.len() > 100
        {
            return Err("请检查网关地址和登录组");
        }
        Ok(())
    }
}

// Never serialize a password into a WebView response.
#[derive(Serialize, Deserialize)]
struct Account {
    username: String,
    password: String,
}

impl Account {
    fn validate_password(&self) -> Result<()> {
        if self.password.is_empty()
            || !self.password.is_ascii()
            || self.password.chars().any(char::is_control)
        {
            return Err("需要可打印的 ASCII 密码");
        }
        Ok(())
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.password.zeroize();
        self.username.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    plan: Plan,
    account: Option<Account>,
    automatic: bool,
    #[serde(default)]
    maintain: bool,
    revision: String,
    fingerprint: [u8; 32],
}

impl Record {
    // Cache the safe summary when the desktop already reads its own profile.
    // Diagnostics must not independently access the vault or trigger a prompt.
    fn summary(&self) -> serde_json::Value {
        let mut options = serde_json::json!(self.plan.options);
        if let Some(o) = options.as_object_mut() {
            o.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "protocol"
                        | "reconnectSeconds"
                        | "disableUdp"
                        | "logLevel"
                        | "minimize"
                        | "remember"
                )
            });
        }
        serde_json::json!({"configured":true,"policy":self.policy(),"options":options})
    }
    fn policy(&self) -> Policy {
        if !self.automatic {
            Policy::Manual
        } else if self.maintain {
            Policy::Maintain
        } else {
            Policy::OnStart
        }
    }

    fn validate_account(&self) -> Result<&Account> {
        let account = self.account.as_ref().ok_or(NOT_READY)?;
        if account.username.trim().is_empty()
            || account.username.encode_utf16().count() > 256
            || account.username.chars().any(char::is_control)
        {
            return Err("请填写有效的用户名");
        }
        if self.plan.options.remember {
            account.validate_password()?;
        } else if self.automatic || !account.password.is_empty() {
            return Err("每次询问密码的方案不能保存密码或自动连接");
        }
        Ok(account)
    }

    fn arguments(&self, interactive: bool) -> Result<Vec<String>> {
        self.plan.validate()?;
        let account = self.validate_account()?;
        let mut args = self.plan.options.arguments()?;
        if !interactive && !self.plan.options.remember {
            return Err("请使用交互登录");
        }
        // Both modes use pipes. Interactive mode asks the user in native secure UI,
        // without ever falling back to console I/O or interactive certificate trust.
        args.extend(["--non-inter".into(), "--passwd-on-stdin".into()]);
        args.push(format!("--user={}", account.username));
        if !self.plan.group.is_empty() {
            args.push(format!("--authgroup={}", self.plan.group));
        }
        args.push(self.plan.target.clone());
        Ok(args)
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    Status,
    Save {
        target: String,
        group: String,
        username: String,
        options: Box<Options>,
        revision: Option<String>,
    },
    Policy {
        policy: Policy,
        revision: String,
    },
    Forget {
        revision: String,
    },
    Connect {
        revision: String,
        interactive: bool,
    },
}

#[derive(Default)]
pub struct Controller {
    pub(crate) profile_summary: Mutex<serde_json::Value>,
    pub notice: Mutex<Option<&'static str>>,
    pub exiting: std::sync::atomic::AtomicBool,
    pub finished: std::sync::atomic::AtomicBool,
    #[cfg(any(windows, target_os = "macos"))]
    runtime: Mutex<reconcile::Reconciler>,
    #[cfg(any(windows, target_os = "macos"))]
    launch: std::sync::atomic::AtomicU64,
    #[cfg(any(windows, target_os = "macos"))]
    reachability: reachability::Monitor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Instance {
    Idle,
    Gui,
    Cli,
    Both,
    Unknown,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    instance: Instance,
    installation_error: Option<&'static str>,
    plan: Option<Plan>,
    username: Option<String>,
    revision: Option<String>,
    policy: Policy,
    pinned: bool,
    notice: Option<&'static str>,
    read_only: bool,
}

fn require_idle(probe: Result<bool>) -> Result<()> {
    if probe? {
        Err(BUSY)
    } else {
        Ok(())
    }
}

fn check_revision(record: Option<&Record>, expected: Option<&str>) -> Result<()> {
    if record.map(|r| r.revision.as_str()) != expected {
        Err(CHANGED)
    } else {
        Ok(())
    }
}

// Both manual and automatic attempts use the same fail-closed gate. Only the reconciler may schedule another attempt.
fn dispatch(
    record: Option<&Record>,
    automatic: bool,
    probe: impl FnOnce() -> Result<bool>,
    fingerprint: impl FnOnce() -> Result<[u8; 32]>,
    launch: impl FnOnce(&Record) -> Result<()>,
) -> Result<Option<&'static str>> {
    if automatic && !record.is_some_and(|r| r.automatic) {
        return Ok(None);
    }
    let record = record.ok_or(NOT_READY)?;
    require_idle(probe())?;
    record.validate_account()?;
    record.plan.validate()?;
    record.plan.options.arguments()?;
    if fingerprint()? != record.fingerprint {
        return Err(CHANGED);
    }
    launch(record)?;
    Ok(Some("已提交连接请求，请以客户端认证和隧道状态为准"))
}

#[cfg(any(windows, target_os = "macos"))]
pub fn output(clear: bool) -> Result<Vec<console::Line>> {
    if tauri::is_dev() {
        return Ok(Vec::new());
    }
    let output = &channel::open()?.output;
    if clear {
        output.clear();
    }
    Ok(output.lines())
}

#[cfg(target_os = "macos")]
pub(crate) fn permitted(id: u64) -> bool {
    channel::open().is_ok_and(|bus| bus.allowed(id))
}

pub fn report(controller: &Controller, clear: bool) -> Result<diagnostics::Report> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        if tauri::is_dev() {
            return Ok(diagnostics::Report::default());
        }
        let bus = channel::open()?;
        if clear {
            bus.cleared();
        }
        let mut report = bus.report();
        report.reachability = controller.reachability.status(bus.current());
        if let Ok(runtime) = controller.runtime.try_lock() {
            report.phase = runtime.phase;
            report.policy = runtime.policy;
            report.session = runtime
                .owned
                .filter(|&id| bus.current() == Some(id))
                .map(|id| id.to_string());
        } else {
            report.phase = Phase::Starting;
            report.session = None;
        }
        if controller.exiting.load(std::sync::atomic::Ordering::SeqCst) {
            report.phase = Phase::Stopping;
        }
        Ok(report)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (controller, clear);
        Ok(diagnostics::Report::default())
    }
}

#[cfg(any(windows, target_os = "macos"))]
pub use lifecycle::{disconnect, shutdown, startup};
#[cfg(not(any(windows, target_os = "macos")))]
pub fn disconnect(_: &Controller, _: &str) -> Result<()> {
    Err("此平台不支持托管连接")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn shutdown(_: &tauri::AppHandle) -> Result<()> {
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
pub use controller::handle;
#[cfg(any(windows, target_os = "macos"))]
pub use platform::instance;
#[cfg(windows)]
pub use windows::worker;

#[cfg(not(any(windows, target_os = "macos")))]
pub fn instance() -> Instance {
    Instance::Unknown
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn handle(_: &tauri::AppHandle, _: Request) -> Result<View> {
    Err("此平台暂不支持 OpenConnect 托管")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Record {
        Record {
            plan: Plan {
                legacy_engine: None,
                options: Options::default(),
                target: "https://vpn.example.invalid/office".into(),
                group: String::new(),
            },
            account: Some(Account {
                username: "test".into(),
                password: "fixture-only".into(),
            }),
            automatic: true,
            maintain: false,
            revision: "first".into(),
            fingerprint: [7; 32],
        }
    }

    #[test]
    fn existing_or_unknown_instance_never_reaches_launch_or_validation() {
        for auto in [true, false] {
            for state in [Ok(true), Err("unknown")] {
                let result = dispatch(Some(&sample()), auto, || state, || panic!(), |_| panic!());
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn pre_upgrade_plan_keeps_historical_defaults() {
        let plan: Plan =
            serde_json::from_str(r#"{"target":"https://example.invalid","group":""}"#).unwrap();
        assert!(plan.options.remember);
        assert_eq!(
            plan.options.arguments().unwrap(),
            ["--protocol=anyconnect", "--reconnect-timeout=300"]
        );
    }

    #[test]
    fn gui_save_requests_are_rejected() {
        let old = r#"{"action":"save","engine":"gui","target":"Example","group":""}"#;
        assert!(serde_json::from_str::<Request>(old).is_err());
        let cli = r#"{"action":"save","target":"https://example.invalid","group":"","username":"test","options":{}}"#;
        assert!(serde_json::from_str::<Request>(cli).is_ok());
    }

    #[test]
    fn old_auto_setting_is_not_an_authorization_to_maintain() {
        let mut value = serde_json::to_value(sample()).unwrap();
        value.as_object_mut().unwrap().remove("maintain");
        let mut record: Record = serde_json::from_value(value).unwrap();
        assert_eq!(record.policy(), Policy::OnStart);
        record.maintain = true;
        assert_eq!(record.policy(), Policy::Maintain);
        record.automatic = false;
        assert_eq!(record.policy(), Policy::Manual);
    }

    #[test]
    fn manual_only_never_persists_password_or_runs_automatically() {
        let mut r = sample();
        r.plan.options.remember = false;
        assert!(r.arguments(true).is_err());
        r.account.as_mut().unwrap().password.clear();
        assert!(r.arguments(true).is_err());
        r.automatic = false;
        assert!(r.arguments(false).is_err());
        assert!(r.arguments(true).is_ok());
        assert_eq!(
            dispatch(Some(&r), true, || panic!(), || panic!(), |_| panic!()),
            Ok(None)
        );
    }

    #[test]
    fn explicit_opt_in_and_matching_version_are_required() {
        let mut record = sample();
        record.automatic = false;
        assert_eq!(
            dispatch(Some(&record), true, || panic!(), || panic!(), |_| panic!()),
            Ok(None)
        );
        assert_eq!(
            dispatch(
                Some(&record),
                false,
                || Ok(false),
                || Ok([8; 32]),
                |_| panic!()
            ),
            Err(CHANGED)
        );
        assert!(check_revision(Some(&record), Some("stale")).is_err());
        assert!(check_revision(Some(&record), None).is_err());
        assert!(dispatch(
            Some(&record),
            false,
            || Ok(false),
            || Ok([7; 32]),
            |r| {
                assert_eq!(r.arguments(false)?.last(), Some(&r.plan.target));
                Ok(())
            }
        )
        .unwrap()
        .is_some());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "creates then removes one unique synthetic Windows Credential Manager record"]
    fn isolated_vault_roundtrip() {
        assert!(vault::load().unwrap().is_none());
        let mut fixture = sample();
        vault::store(&mut fixture).unwrap();
        let first = fixture.revision.clone();
        fixture.automatic = false;
        vault::store(&mut fixture).unwrap();
        let restored = vault::load();
        vault::forget().unwrap();
        assert!(vault::load().unwrap().is_none());
        let restored = restored.unwrap().unwrap();
        assert!(!restored.automatic);
        assert_ne!(first, restored.revision);
        assert!(restored
            .account
            .as_ref()
            .is_some_and(|a| a.password == "fixture-only"));
    }

    #[test]
    fn a_failed_start_is_not_retried_or_reported_as_connected() {
        let mut attempts = 0;
        let result = dispatch(
            Some(&sample()),
            true,
            || Ok(false),
            || Ok([7; 32]),
            |_| {
                attempts += 1;
                Err("cancelled")
            },
        );
        assert_eq!(attempts, 1);
        assert_eq!(result, Err("cancelled"));
    }

    #[test]
    fn cli_arguments_never_contain_password_and_reject_ambiguous_targets() {
        let mut record = sample();
        let interactive = record.arguments(true).unwrap();
        assert!(interactive.iter().any(|a| a == "--non-inter"));
        assert!(interactive.iter().any(|a| a == "--passwd-on-stdin"));
        assert!(!interactive.join(" ").contains("fixture-only"));
        let args = record.arguments(false).unwrap();
        assert!(args.iter().any(|a| a == "--passwd-on-stdin"));
        assert!(args.iter().any(|a| a == "--non-inter"));
        assert!(!args.join(" ").contains("fixture-only"));
        for bad in [
            "http://example.invalid",
            "https://user@example.invalid",
            "--config=x",
            "https://example.invalid/?x=1",
            "https://example.invalid\nfoo",
        ] {
            record.plan.target = bad.into();
            assert!(record.arguments(false).is_err());
        }
    }
}
