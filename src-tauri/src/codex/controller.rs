use super::{browser, desktop, profile, server};
use crate::{oc, singbox};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Manager};

const CANCEL: &str = "已取消切换";
const DIR: &str = "未找到 Codex 配置目录";
const LOST: &str = "Codex 应用分流或代理实例已发生变化，已停止切换";

#[derive(Default, Clone)]
struct Progress {
    phase: String,
    notice: String,
    error: String,
    cancellable: bool,
    company: Option<bool>,
    isp: Option<bool>,
    proxy: Option<bool>,
    revision: Option<String>,
    route: Option<singbox::LinkedRoute>,
}
impl Progress {
    fn target_reachable(&self, subscription: bool) -> bool {
        if subscription {
            self.isp == Some(true)
        } else {
            // The company gateway uses the VPN. Public proxy probes are diagnostic only.
            self.company == Some(true)
        }
    }
}
#[derive(Default)]
pub struct Controller {
    busy: AtomicBool,
    cancel: AtomicBool,
    state: Mutex<Progress>,
}
impl Controller {
    pub(crate) fn migrate<T>(&self, run: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        if self.busy.swap(true, SeqCst) {
            return Err("请等待 Codex 切换完成".into());
        }
        let _guard = End(self);
        run()
    }
    fn edit(&self, f: impl FnOnce(&mut Progress)) {
        let mut progress = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut progress)
    }
    fn phase(&self, s: &str) {
        self.edit(|p| p.phase = s.into())
    }
}
fn home() -> Result<PathBuf, String> {
    let root = std::env::var_os("CODEX_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".codex")))
        .ok_or(DIR)?;
    if !root.is_absolute() {
        return Err(DIR.into());
    }
    Ok(root)
}
pub fn in_company_mode() -> bool {
    home()
        .and_then(|p| profile::inspect(&p))
        .is_ok_and(|s| s.mode == "api")
}
pub fn busy(app: &AppHandle) -> bool {
    app.state::<Controller>().busy.load(SeqCst)
}
pub fn cancelled(app: &AppHandle) -> bool {
    app.state::<Controller>().cancel.load(SeqCst)
        || app.state::<oc::Controller>().exiting.load(SeqCst)
}
fn proceed(app: &AppHandle) -> Result<(), String> {
    if cancelled(app) {
        Err(CANCEL.into())
    } else {
        Ok(())
    }
}
fn link(subscription: bool) -> singbox::Link {
    if subscription {
        singbox::Link::Isp
    } else {
        singbox::Link::Normal
    }
}
fn view(app: &AppHandle, c: &Controller) -> Value {
    let p = c.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let busy = c.busy.load(SeqCst);
    let ro = tauri::is_dev();
    let info = if ro {
        None
    } else {
        home().and_then(|p| profile::inspect(&p)).ok()
    };
    let mode = info.as_ref().map(|i| i.mode.as_str()).unwrap_or("unknown");
    let current = singbox::linked_route(app);
    let subscribed = mode == "subscription";
    let network = mode != "unknown" && current.is_some_and(|r| r.matches_mode(link(subscribed)));
    let tools = network
        && current.is_some_and(|r| {
            info.as_ref().and_then(|i| i.tool_port)
                == Some(if subscribed { r.port } else { r.normal_port })
        });
    let same = info
        .as_ref()
        .is_some_and(|i| p.revision.as_ref() == Some(&i.revision));
    let verified = !busy && same && tools && p.route == current && p.target_reachable(subscribed);
    json!({"mode":mode,"backup":info.is_some_and(|i|i.backup),"running":desktop::running(),
        "busy":busy,"phase":p.phase,"error":p.error,"notice":p.notice,
        "verified":verified,"readOnly":ro,"cli":desktop::find().is_some(),"browser":browser::find().is_some(),
        "ispBypass":current.is_some_and(|r|r.isp_bypass),
        "network":network,"tools":tools,"proxy":if current==p.route{p.proxy}else{None},"company":p.company,"isp":if current==p.route{p.isp}else{None},"cancellable":busy&&p.cancellable})
}

fn verify_isp(app: &AppHandle, c: &Controller, route: singbox::LinkedRoute) -> Result<(), String> {
    let result = route.verify().and_then(|_| {
        if route.protected && !desktop::test_isp_tun(route.ip, route.region) {
            return Err("TUN 实际出口未通过预期静态 IP 验证，已中止操作".into());
        }
        if singbox::linked_route(app) == Some(route) {
            Ok(())
        } else {
            Err(LOST.into())
        }
    });
    c.edit(|p| {
        p.route = Some(route);
        p.isp = Some(result.is_ok())
    });
    proceed(app)?;
    result
}

fn transaction(
    home: &Path,
    info: &profile::Info,
    target: profile::Target,
    verify: impl FnOnce() -> Result<(), String>,
) -> Result<String, String> {
    let change = profile::switch(home, &info.revision, target)?;
    let result = verify().and_then(|_| {
        let after = profile::inspect(home)?;
        let correct_mode = match target {
            profile::Target::Subscription(_) => {
                after.mode == "subscription" && after.provider == "openai"
            }
            profile::Target::Api(_) => {
                after.mode == "api"
                    && after.provider != "openai"
                    && after.company_host == info.company_host
                    && after.company_port == info.company_port
            }
        };
        if correct_mode && after.tool_port == Some(target.port()) {
            Ok(after.revision)
        } else {
            Err("未能确认目标配置".into())
        }
    });
    match result {
        Ok(revision) => {
            change.commit()?;
            Ok(revision)
        }
        Err(msg) => {
            if change.rollback().is_err() {
                return Err(format!(
                    "{msg}。配置已在外部变化，未能还原，请检查 config.toml 和 netdock/api.toml"
                ));
            }
            Err(format!("{msg}。已保留切换前的配置。"))
        }
    }
}

fn restart_switch(
    app: &AppHandle,
    c: &Controller,
    dir: &Path,
    current: &profile::Info,
    subscription: bool,
    work: impl FnOnce(singbox::LinkedRoute) -> Result<String, String>,
) -> Result<String, String> {
    proceed(app)?;
    app.state::<singbox::Controller>().ensure_link(app)?;
    c.phase("请求 Codex 桌面端正常退出，等待旧会话关闭");
    let closed = desktop::close_for_switch()?;
    c.phase(if subscription {
        "准备固定 ISP 分流，可能需要管理员授权"
    } else {
        "准备公司 VPN 和普通代理分流，可能需要管理员授权"
    });
    let result =
        proceed(app).and_then(|_| singbox::with_linked_route(app, link(subscription), work));
    if result.is_err()
        && closed
        && !app.state::<oc::Controller>().exiting.load(SeqCst)
        && profile::inspect(dir).is_ok_and(|next| next.mode == current.mode)
        && singbox::linked_route(app)
            .is_some_and(|r| r.matches_mode(link(current.mode == "subscription")))
    {
        desktop::open_chat();
    }
    result
}

fn switch(app: &AppHandle, c: &Controller, action: &str) -> Result<(), String> {
    let dir = home()?;
    let current = profile::inspect(&dir)?;
    if current.mode == "unknown" {
        return Err("请检查当前公司 API 服务商或订阅配置".into());
    }
    proceed(app)?;
    if action == "check" || action == "api" {
        c.phase("检查公司 API 的 VPN 路由和 TLS");
        let ok = desktop::company(&current.company_host, current.company_port);
        c.edit(|p| p.company = Some(ok));
        proceed(app)?;
        if action == "check" {
            if current.mode == "api" {
                c.phase("核对运行中的普通代理");
                let route = singbox::linked_route(app).ok_or("请先启动受管 sing-box")?;
                let proxy = route.normal_reachable();
                c.edit(|p| {
                    p.route = Some(route);
                    p.proxy = Some(proxy);
                });
                proceed(app)?;
                if singbox::linked_route(app) != Some(route) {
                    return Err(LOST.into());
                }
                c.phase("核对固定 ISP 入口");
                verify_isp(app, c, route)?;
                c.edit(|p| {
                    p.notice = if !ok {
                        "公司 VPN 或 TLS 尚未通过。"
                    } else if !proxy {
                        "公司 API 可达，普通代理探测未通过，不影响切回公司 API。"
                    } else if !route.normal || current.tool_port != Some(route.normal_port) {
                        "公司 API 与普通代理可达。请重新核验公司 API 以同步应用和命令行分流。"
                    } else {
                        "公司 VPN、TLS、普通代理和固定 ISP 入口已通过预检。"
                    }
                    .into()
                });
                return Ok(());
            }
            c.phase("核对运行中 ISP 的静态 IP 和配置的地区");
            let Some(route) = singbox::linked_route(app) else {
                return Err("请先启动受管 sing-box，确认已配置静态 ISP".into());
            };
            verify_isp(app, c, route)?;
            c.edit(|p| {
                p.notice = if ok {
                    "公司 API 与固定出口可达。预检未更改配置或登录状态。"
                } else {
                    "固定出口可达，公司 API 的 VPN 或 TLS 暂未通过。"
                }
                .into()
            });
            return Ok(());
        }
        if current.mode == "subscription" && !current.backup {
            return Err("需要已备份的公司 API 配置".into());
        }
        if !ok {
            return Err("未确认公司 API 经过 VPN 且 TLS 正常，请先检查 OpenConnect".into());
        }
        let revision = restart_switch(app, c, &dir, &current, false, |route| {
            proceed(app)?;
            c.edit(|p| p.route = Some(route));
            c.phase("恢复公司 API 配置并复核 VPN 选路");
            transaction(
                &dir,
                &current,
                profile::Target::Api(route.normal_port),
                || {
                    let ok = desktop::company(&current.company_host, current.company_port);
                    c.edit(|p| p.company = Some(ok));
                    if !ok {
                        return Err("网络切换后公司 API 的 VPN 或 TLS 检查未通过".into());
                    }
                    if singbox::linked_route(app) != Some(route) {
                        return Err(LOST.into());
                    }
                    proceed(app)
                },
            )
        })?;
        c.edit(|p| p.revision = Some(revision));
    } else {
        // Check before asking the desktop to close. Proxy is not a verified ISP.
        if app.state::<singbox::Controller>().isp_bypassed(app)? {
            return Err("请先在 sing-box「订阅」取消 ISP 熔断，再核验或切换订阅。".into());
        }
        let cli = desktop::find().ok_or("未找到已安装 Codex 桌面包内的官方 CLI")?;
        let revision = restart_switch(app, c, &dir, &current, true, |route| {
            proceed(app)?;
            c.phase("核对固定出口 IP 与配置的地区");
            // A URLTest group may still be selecting its first live chain.
            if verify_isp(app, c, route).is_err() {
                proceed(app)?;
                thread::sleep(Duration::from_secs(2));
                verify_isp(app, c, route)?;
            }
            c.phase("备份并切换 config.toml");
            let guard = || {
                proceed(app)?;
                if singbox::linked_route(app) != Some(route) {
                    return Err(LOST.into());
                }
                Ok(())
            };
            guard()?;
            transaction(
                &dir,
                &current,
                profile::Target::Subscription(route.port),
                || {
                    guard()?;
                    c.phase("通过官方 Codex 服务核验登录方式和服务商");
                    let mut last_check = Instant::now();
                    server::ensure(
                        &cli,
                        &dir,
                        route.port,
                        || {
                            guard()?;
                            if last_check.elapsed() > Duration::from_secs(20) {
                                verify_isp(app, c, route)?;
                                last_check = Instant::now();
                            }
                            Ok(())
                        },
                        |link| {
                            guard()?;
                            c.phase("验证登录浏览器出口");
                            verify_isp(app, c, route)?;
                            let browser =
                                browser::find().ok_or("请安装标准版 Chrome 或 Edge 后重新登录")?;
                            c.phase("请在专用浏览器中完成 ChatGPT 登录");
                            browser::open(&browser, route.port, link, guard)
                        },
                    )?;
                    c.phase("核对登录后的出口与订阅配置");
                    guard()?;
                    verify_isp(app, c, route)
                },
            )
        })?;
        c.edit(|p| p.revision = Some(revision));
    }
    c.edit(|p| p.cancellable = false);
    let opened = !cancelled(app) && desktop::open_chat();
    c.edit(|p| {
        p.notice = if opened {
            "已核对默认配置并请求打开新对话。旧对话保持原服务商。"
        } else {
            "已切换配置，未能打开新对话，请重新打开 Codex。"
        }
        .into()
    });
    Ok(())
}

struct End<'a>(&'a Controller);
impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, SeqCst)
    }
}

pub fn handle(app: &AppHandle, action: &str) -> Result<Value, String> {
    let c = app.state::<Controller>();
    if action == "view" {
        return Ok(view(app, &c));
    }
    if tauri::is_dev() {
        return Err("开发模式不执行 Codex 切换".into());
    }
    if action == "cancel" {
        c.edit(|p| {
            if p.cancellable {
                c.cancel.store(true, SeqCst)
            }
        });
        return Ok(view(app, &c));
    }
    if !matches!(action, "check" | "subscription" | "api") {
        return Err("不支持的切换操作".into());
    }
    if c.busy.swap(true, SeqCst) {
        return Ok(view(app, &c));
    }
    let end = End(&c);
    c.cancel.store(false, SeqCst);
    c.edit(|p| {
        *p = Progress {
            phase: "检查 Codex 配置".into(),
            cancellable: true,
            ..Default::default()
        }
    });
    let result = switch(app, &c, action);
    c.edit(|p| {
        p.cancellable = false;
        p.phase.clear();
        if let Err(e) = result {
            p.error = e;
            p.revision = None;
        }
    });
    drop(end);
    Ok(view(app, &c))
}
pub fn shutdown(app: &AppHandle) -> Result<(), &'static str> {
    let c = app.state::<Controller>();
    c.cancel.store(true, SeqCst);
    let deadline = Instant::now() + Duration::from_secs(15);
    while c.busy.load(SeqCst) {
        if Instant::now() >= deadline {
            return Err("Codex 切换尚未结束，请重试退出");
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn api_reachability_is_independent_of_public_probes() {
        let mut p = Progress {
            company: Some(true),
            ..Progress::default()
        };
        assert!(p.target_reachable(false));
        p.proxy = Some(false);
        p.isp = Some(false);
        assert!(p.target_reachable(false));
        assert!(!p.target_reachable(true));
        p.company = Some(false);
        p.isp = Some(true);
        assert!(!p.target_reachable(false));
        assert!(p.target_reachable(true));
    }

    #[test]
    fn config_and_login_transaction_preserves_api_on_cancel_and_return() {
        let dir = std::env::temp_dir().join(format!("netdock-switch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("config.toml");
        let original="model_provider='work'\nforced_login_method='api'\n[model_providers.work]\nname='test'\nbase_url='https://example.invalid/v1'\nwire_api='responses'\n";
        std::fs::write(&file, original).unwrap();
        let inspect = || profile::inspect(&dir).unwrap();
        let cancelled = transaction(
            &dir,
            &inspect(),
            profile::Target::Subscription(20809),
            || {
                assert_eq!(inspect().mode, "subscription");
                assert_eq!(inspect().tool_port, Some(20809));
                Err(CANCEL.into())
            },
        );
        assert!(cancelled.is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
        transaction(
            &dir,
            &inspect(),
            profile::Target::Subscription(20809),
            || Ok(()),
        )
        .unwrap();
        assert!(inspect().backup);
        let active = std::fs::read(&file).unwrap();
        assert!(
            transaction(&dir, &inspect(), profile::Target::Api(20808), || Err(
                CANCEL.into()
            ))
            .is_err()
        );
        assert_eq!(std::fs::read(&file).unwrap(), active);
        transaction(&dir, &inspect(), profile::Target::Api(20808), || Ok(())).unwrap();
        assert_eq!(inspect().mode, "api");
        assert_eq!(inspect().tool_port, Some(20808));
        assert_eq!(
            std::fs::read_to_string(dir.join("netdock/api.toml")).unwrap(),
            original
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    #[ignore = "checks registered Windows desktop package and performs one corporate TLS handshake without HTTP"]
    fn local_codex_preflight() -> Result<(), String> {
        assert!(desktop::find().is_some(), "missing official package");
        assert!(browser::find().is_some(), "missing login browser");
        let info = profile::inspect(&home()?)?;
        assert!(info.mode == "api" || info.backup);
        assert!(
            desktop::company(&info.company_host, info.company_port),
            "no VPN TLS"
        );
        Ok(())
    }
}
