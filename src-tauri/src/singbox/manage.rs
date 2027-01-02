#[cfg(windows)]
use super::Link;
use super::{
    fallback,
    import::{self, Snapshot},
    office, policy, runtime, startup, storage, subscriptions, system, tun, Plan,
};
use crate::{bindings, oc, BindingAccess};

#[cfg(windows)]
pub(crate) struct LinkClient {
    pub busy: fn(&AppHandle) -> bool,
    pub cancelled: fn(&AppHandle) -> bool,
    pub protected: fn() -> bool,
}

use import::pool::{isp_selector, unsafe_tls, Pool, ISP_CHAIN};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{atomic::Ordering, Mutex},
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Manager};

const TLS: &str = "所选线路包含跳过 TLS 证书验证的节点，请先在接入设置确认或换线";
const BUSY: &str = "sing-box 正在执行其他操作，请稍后重试";
const OFF: &str = "请先停止托管代理再更新配置文件";
const DEV: &str = "请使用打包后的桌面应用";
const NO_SOURCE: &str = "请先导入本机配置，或重新加载有效的 profile.json 和 plan.json";
const DIR: &str = "无法访问 sing-box 本地配置目录";

enum Activation {
    AutoConnect,
    Explicit,
}

impl Activation {
    fn check_tls(self, plan: &Plan, cfg: &Value) -> Result<(), String> {
        // Resume the saved selection without recording consent for later manual changes.
        if matches!(self, Self::Explicit) && !plan.accept_insecure && unsafe_tls(cfg) {
            return Err(TLS.into());
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Controller(Mutex<State>);
impl Controller {
    pub(crate) fn migrate<T>(
        &self,
        replace: bool,
        run: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let mut state = self.0.try_lock().map_err(|_| BUSY)?;
        if replace && (state.active.is_some() || state.starting) {
            return Err(OFF.into());
        }
        let result = run()?;
        if replace {
            *state = State::default();
        }
        Ok(result)
    }

    #[cfg(windows)]
    pub(crate) fn ensure_link(&self, app: &AppHandle) -> Result<(), String> {
        let mut state = self.0.try_lock().map_err(|_| BUSY)?;
        state.init(&root(app)?);
        if state.plan.switch_enabled() && state.plan.tun {
            Ok(())
        } else {
            Err("请先在 sing-box 配置进程联动规则、允许应用中心切换并打开 TUN。".into())
        }
    }

    #[cfg(windows)]
    pub(crate) fn isp_bypassed(&self, app: &AppHandle) -> Result<bool, String> {
        let mut state = self.0.try_lock().map_err(|_| BUSY)?;
        state.init(&root(app)?);
        Ok(state.plan.isp_bypass)
    }
}
struct Active {
    meter: std::sync::Arc<Mutex<super::usage::Meter>>,
    labels: std::sync::Arc<super::topology::Labels>,
    // Pin the expected exit to the running core, even across pending edits and rollback.
    landing_ip: Option<std::net::IpAddr>,
    id: uuid::Uuid,
    watch: Option<tun::Watch>,
    sample: startup::Sample,
    running: runtime::Running,
    rules: runtime::live::Session,
    ipv6: Option<fallback::Session>,
    plan: Plan,
    config: Value,
}
#[derive(Default)]
struct State {
    initialized: bool,
    preference: startup::Preference,
    starting: bool,
    startup_error: bool,
    last_recovery: Option<Instant>,
    source: Option<Snapshot>,
    plan: Plan,
    active: Option<Active>,
    missing: Value,
    notice: String,
}
fn root(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app
        .path()
        .app_local_data_dir()
        .map_err(|_| DIR)?
        .join("singbox"))
}
fn exiting(app: &AppHandle) -> bool {
    app.state::<oc::Controller>().exiting.load(Ordering::SeqCst)
}

pub fn choose_app(app: &AppHandle) -> Result<Option<String>, String> {
    if tauri::is_dev() {
        return Err(DEV.into());
    }
    let lock = app.state::<BindingAccess>();
    let _guard = lock.0.try_lock().map_err(|_| BUSY)?;
    let Some(path) = bindings::choose_file(app, "选择应用程序", "应用程序 (*.exe)\0*.exe\0\0")?
    else {
        return Ok(None);
    };
    #[cfg(target_os = "macos")]
    if path.extension().is_some_and(|e| e == "app") && path.is_dir() {
        return Ok(Some(path.to_str().ok_or("不支持该程序路径")?.into()));
    }
    bindings::check_local_file(&path)?;
    Ok(Some(path.to_str().ok_or("不支持该程序路径")?.into()))
}

pub(super) fn compile(source: &Snapshot, plan: &Plan) -> Result<Value, String> {
    let mut sets = import::live::Sets::default();
    let mut cfg = import::compile_with(source, plan, Some(&mut sets))?;
    sets.add(
        import::live::OFFICE,
        vec![office::candidates(plan, &source.oc_domains, "")],
    );
    policy::install(&mut cfg, plan, &mut sets)?;
    sets.install(&mut cfg, plan)?;
    let vpn = system::vpn_routes(plan.tun)?;
    if plan.tun {
        #[cfg(windows)]
        if plan.system_proxy {
            cfg["inbounds"].as_array_mut().ok_or(NO_SOURCE)?.push(json!({
                "type":"mixed","tag":"wininet","listen":system::MANAGED_IP,"listen_port":plan.port
            }));
        }
        cfg["route"]["auto_detect_interface"] = json!(true);
        let mut tun = json!({
            "type":"tun","tag":"app-tun",
            "address":[format!("{}/30", system::TUN_ADDR),"fdfe:dcba:9876::1/126"],
            "auto_route":true,"strict_route":false,"stack":"mixed",
            "route_exclude_address":vpn.exclude
        });
        if cfg!(windows) {
            tun["interface_name"] = json!("NetDock-TUN");
        }
        cfg["inbounds"].as_array_mut().ok_or(NO_SOURCE)?.push(tun);
    }
    office::install(&mut cfg, plan, &vpn, &source.oc_domains, "")?;
    if plan.tun {
        tun::install(&mut cfg)?;
    }
    Ok(cfg)
}

// Windows can route an outbound UDP datagram back to the same TUN even
// with auto_detect_interface. Sending it DIRECT a second time creates a
// new socket and repeats the cycle. Match the managed core only, never
// the original application's datagram or either explicit proxy listener.
#[cfg(target_os = "macos")]
const MANAGED_CORE: &str = r"/Contents/Resources/core/sing-box$";
#[cfg(windows)]
const MANAGED_CORE: &str =
    r"(?i)[\\/]app\.netdock\.desktop[\\/]singbox[\\/]core[\\/]sing-box\.exe$";

pub(super) fn udp_reentry_guard() -> Value {
    json!({
        "inbound":["app-tun"], "network":"udp",
        "process_path_regex":[MANAGED_CORE],
        "action":"reject", "method":"drop"
    })
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkedRoute {
    id: uuid::Uuid,
    pub port: u16,
    pub ip: std::net::IpAddr,
    pub region: Option<[u8; 2]>,
    pub protected: bool,
    pub isp_bypass: bool,
    pub normal: bool,
    pub normal_port: u16,
}
#[cfg(windows)]
impl LinkedRoute {
    pub fn verify(self) -> Result<(), String> {
        if self.isp_bypass {
            return Err("ISP 已熔断，当前使用 Proxy，无法核验静态 IP。".into());
        }
        match system::trace(self.port, self.region) {
            Some((addr, true)) if addr == self.ip => Ok(()),
            Some(_) => Err("出口不符合预期的静态 IP，未放行登录".into()),
            None => Err("未能从 ISP 入口确认出口地址和配置的地区，请检查代理链".into()),
        }
    }
}
#[cfg(windows)]
fn route(active: &mut Active) -> Option<LinkedRoute> {
    if !active.running.alive() {
        return None;
    }
    let ip = active.landing_ip?;
    let tun = active.plan.switch_enabled() && active.plan.tun && runtime::tun_up();
    Some(LinkedRoute {
        id: active.id,
        port: active.plan.isp_port,
        ip,
        region: active.plan.region(),
        protected: active.plan.linked() == Some(Link::Isp) && tun && !active.plan.isp_bypass,
        isp_bypass: active.plan.isp_bypass,
        normal: active.plan.linked() == Some(Link::Normal) && tun,
        normal_port: active.plan.port,
    })
}
#[cfg(windows)]
pub(crate) fn linked_route(app: &AppHandle) -> Option<LinkedRoute> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.try_lock().ok()?;
    route(state.active.as_mut()?)
}
#[cfg(windows)]
fn change_link(plan: &mut Plan, link: Link) -> Result<(), String> {
    if !plan.switch_enabled() || !plan.tun {
        return Err("请先配置联动出口并在分流概览允许切换，再启用 TUN。".into());
    }
    plan.routing.as_mut().ok_or(NO_SOURCE)?.linked = link;
    Ok(())
}

#[cfg(windows)]
impl LinkedRoute {
    pub fn matches_mode(self, link: Link) -> bool {
        if link == Link::Isp {
            self.protected
        } else {
            self.normal
        }
    }
    pub fn normal_reachable(self) -> bool {
        system::egress(self.normal_port).is_some()
    }
}

// The desktop is closed before the adapter changes. Never hold the state
// mutex during login, network checks or config edits. The client's busy flag
// excludes other writers until the operation has committed or rolled back.
#[cfg(windows)]
pub(crate) fn with_linked_route<T>(
    app: &AppHandle,
    link: Link,
    work: impl FnOnce(LinkedRoute) -> Result<T, String>,
) -> Result<T, String> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.lock().map_err(|_| BUSY)?;
    if state.starting {
        return Err("sing-box 正在自动连接，完成后请再切换".into());
    }
    let dir = root(app)?;
    state.init(&dir);
    state.reconcile(&dir);
    if let Some(current) = state
        .active
        .as_mut()
        .and_then(route)
        .filter(|r| r.matches_mode(link))
    {
        drop(state);
        return work(current);
    }
    let saved = state.plan.clone();
    let pending = state.missing.clone();
    let previous = state
        .active
        .as_ref()
        .map(|a| (a.plan.clone(), a.config.clone(), a.landing_ip));
    let mut plan = saved.clone();
    change_link(&mut plan, link)?;
    let cfg = compile(state.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
    fallback::check(&storage::exe(&dir), &cfg, &plan)?;
    if (app.state::<LinkClient>().cancelled)(app) {
        return Err("操作已取消".into());
    }
    let hot = previous.as_ref().is_some_and(|(old, prior, _)| {
        let mut changed = old.clone();
        if change_link(&mut changed, link).is_err() {
            return false;
        }
        old.tun
            && old.linked().is_some()
            && changed == plan
            && prior["route"]["rules"] == cfg["route"]["rules"]
            && prior["inbounds"] == cfg["inbounds"]
            && prior["dns"] == cfg["dns"]
            && prior["outbounds"]
                .as_array()
                .zip(cfg["outbounds"].as_array())
                .is_some_and(|(a, b)| {
                    a.iter()
                        .filter(|o| o["tag"] != "nd-provider")
                        .eq(b.iter().filter(|o| o["tag"] != "nd-provider"))
                })
    });
    let started = if hot {
        state.active.as_mut().ok_or(NO_SOURCE)?.update(
            &dir,
            plan.clone(),
            &cfg,
            "provider",
            || storage::save(&dir.join(storage::PLAN), &plan),
        )?;
        state.plan = plan;
        Ok(())
    } else {
        state.activate(&dir, plan, &cfg, app, Activation::Explicit)
    };
    let current = state.active.as_mut().and_then(route);
    if let (Err(error), Some(_)) = (&started, &state.active) {
        return Err(error.clone());
    }
    drop(state);
    let result = started
        .and_then(|_| {
            current
                .filter(|r| r.matches_mode(link))
                .ok_or_else(|| "无法确认 应用 TUN 和目标出口".to_owned())
        })
        .and_then(work);
    let Err(error) = result else { return result };
    let mut state = controller.0.lock().map_err(|_| BUSY)?;
    let restored = (|| -> Result<(), String> {
        let previous = previous.filter(|_| !exiting(app));
        if hot {
            let (plan, config, _) = previous.ok_or(BUSY)?;
            state.active.as_mut().ok_or(NO_SOURCE)?.update(
                &dir,
                plan,
                &config,
                "provider",
                || storage::save(&dir.join(storage::PLAN), &saved),
            )?;
            state.plan = saved;
            return Ok(());
        }
        state.stop_for(&dir, previous.as_ref().map(|(plan, _, _)| plan))?;
        let restore_file = storage::save(&dir.join(storage::PLAN), &saved);
        state.plan = saved;
        state.missing = pending;
        if let Some((plan, config, ip)) = previous {
            state.launch(&dir, plan, &config, ip)?;
        }
        restore_file
    })();
    match restored {
        Ok(()) => Err(format!("{error}。已还原原网络方案。")),
        Err(e) => {
            if state.active.is_none() {
                system::restore(&dir)?;
                if e == error {
                    return Err(format!(
                        "切换和恢复原网络均未完成。{error}。可在 sing-box 页面重试启动，无需关闭自动连接。"
                    ));
                }
            }
            Err(format!(
                "{error}。未能完整恢复原网络，请先检查 sing-box。{e}"
            ))
        }
    }
}
fn probe(plan: &Plan, expected: Option<std::net::IpAddr>) -> String {
    let (normal, fixed) = thread::scope(|s| {
        let first = s.spawn(|| system::probe(plan.port));
        let mut fixed = system::probe(plan.isp_port);
        // The first dial may precede urltest's first successful chain selection.
        if !plan.isp_bypass && plan.isp.is_empty() && fixed == "未收到 HTTPS 204" {
            thread::sleep(Duration::from_secs(2));
            fixed = system::probe(plan.isp_port);
        }
        (first.join().unwrap_or_else(|_| "测试失败".into()), fixed)
    });
    if plan.isp_bypass {
        return format!("常规入口 {normal} · ISP 入口（已熔断，走 Proxy）{fixed}。可在「订阅」单独测试 ISP 地址。");
    }
    let (a, trace) = thread::scope(|s| {
        let first = s.spawn(|| system::egress(plan.port));
        let other = system::trace(plan.isp_port, plan.region());
        (first.join().unwrap_or(None), other)
    });
    let b = trace.map(|(ip, _)| ip);
    let region = match (plan.region(), trace) {
        (Some(_), Some((_, true))) => "出口地区符合预期。",
        (Some(_), _) => "未确认预期出口地区。",
        _ => "",
    };
    let route = match (a, b) {
        (Some(x), Some(y)) if x == y => "两入口观测到相同出口，请检查规则",
        (Some(_), Some(_)) => "两入口出口不同",
        _ => "未能对比两个出口",
    };
    let landing = match (b, expected) {
        (Some(x), Some(y)) if x == y => "ISP 公网 IP 与预期出口一致",
        (Some(_), Some(_)) => "ISP 公网 IP 与预期出口不同，请核对供应商出口",
        _ => "未确认 ISP 公网 IP",
    };
    format!("常规入口 {normal} · ISP 入口 {fixed}。{route}。{landing}。{region}")
}

fn unavailable(missing: &Value, key: &str, id: &str) -> bool {
    missing[key]
        .as_array()
        .is_some_and(|v| v.iter().any(|item| item == id))
}

impl Active {
    fn wininet(&self) -> bool {
        self.config["inbounds"]
            .as_array()
            .is_some_and(|a| a.iter().any(|i| i["tag"] == "wininet"))
    }

    fn update(
        &mut self,
        dir: &Path,
        plan: Plan,
        next: &Value,
        action: &str,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if !self.running.alive() {
            return Err("内核已退出，请刷新状态".into());
        }
        let mut changes = vec![];
        let out = self.config["outbounds"].as_array().ok_or(NO_SOURCE)?;
        for (lane, group) in [
            ("node", "proxy"),
            ("isp", ISP_CHAIN),
            ("ispBypass", "isp"),
            ("provider", "nd-provider"),
        ] {
            if action != lane && (action != "apply" || lane == "provider") {
                continue;
            }
            let (index, entry) = out
                .iter()
                .enumerate()
                .find(|(_, o)| o["tag"] == group)
                .ok_or(NO_SOURCE)?;
            let old = entry["default"].as_str().ok_or(NO_SOURCE)?;
            let selected = next["outbounds"]
                .as_array()
                .ok_or(NO_SOURCE)?
                .iter()
                .find(|o| o["tag"] == group)
                .and_then(|o| o["default"].as_str())
                .ok_or(NO_SOURCE)?;
            if selected == old {
                continue;
            }
            if !entry["outbounds"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == selected))
            {
                return Err("新线路尚未载入内核，请应用并重启".into());
            }
            changes.push((index, group, old.to_owned(), selected));
        }
        let change_proxy = plan.system_proxy != self.plan.system_proxy
            || plan.clear_proxy != self.plan.clear_proxy
            || (plan.system_proxy && plan.bypass != self.plan.bypass);
        let mut attempted = 0;
        let mut proxy_changed = false;
        let result = (|| {
            for (_, group, _, new) in &changes {
                attempted += 1;
                self.running.select(group, new)?;
            }
            if change_proxy {
                system::change(dir, &self.plan, &plan)?;
                proxy_changed = true;
            }
            if matches!(action, "node" | "isp" | "ispBypass") {
                persist()
            } else {
                self.rules.update(&mut self.config, next, persist)
            }
        })();
        if let Err(err) = result {
            let mut restored = !proxy_changed || system::change(dir, &plan, &self.plan).is_ok();
            for (_, group, old, _) in changes[..attempted].iter().rev() {
                restored &= self.running.select(group, old).is_ok();
            }
            return if restored {
                Err(err)
            } else {
                Err(format!("{err}。未能确认回退结果，请核对运行状态"))
            };
        }
        if !changes.is_empty() {
            self.id = uuid::Uuid::new_v4();
            self.watch = Some(tun::Watch::default());
            if !matches!(action, "provider" | "ispBypass") {
                self.sample = startup::begin(plan.port);
            }
        }
        for (index, _, _, new) in changes {
            self.config["outbounds"][index]["default"] = json!(new);
        }
        if let Some(fallback) = &self.ipv6 {
            fallback.change(plan.ipv6_mode);
        }
        self.plan = plan;
        Ok(())
    }
}

impl State {
    fn load(&mut self, dir: &Path) -> Result<(), String> {
        let (source, plan) = storage::load(dir)?;
        self.source = Some(source);
        self.plan = plan;
        Ok(())
    }
    fn init(&mut self, dir: &Path) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        if dir.join(storage::PROFILE).exists() {
            if let Err(e) = self.load(dir) {
                self.notice = format!("{e}。可打开配置目录修正后重新加载。");
            }
        }
    }
    fn needs_restart(&self, plan: &Plan) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let prev = &active.plan;
        plan.port != prev.port
            || plan.isp_port != prev.isp_port
            || plan.tun != prev.tun
            || plan.routing != prev.routing
            || (cfg!(windows) && plan.tun && plan.system_proxy && !active.wininet())
            || unavailable(&self.missing, "node", &plan.node)
            || unavailable(&self.missing, "isp", &plan.isp)
    }
    fn view(&self, notice: String) -> Value {
        let active = self.active.as_ref().map(|a| &a.plan);
        let mut listeners = active.cloned();
        if let Some(own) = &mut listeners {
            own.system_proxy = self.active.as_ref().is_some_and(Active::wininet);
        }
        json!({"catalog":self.source.as_ref().map(|s|&s.catalog),"plan":self.plan,"active":active,
          "autoConnect":self.preference.auto_connect,"starting":self.starting,
          "startupError":self.startup_error,"google":self.active.as_ref().and_then(|a|a.sample.get()),
          "ipv6":self.active.as_ref().and_then(|a|a.ipv6.as_ref()).map(|s|s.view()),
          "running":active.is_some(),"needsRestart":self.needs_restart(&self.plan),
          "missing":self.missing,"wininet":self.active.as_ref().is_some_and(Active::wininet),"notice":if notice.is_empty(){&self.notice}else{&notice},
          "version":if self.source.is_some(){"1.13.14"}else{""},
          "readOnly":tauri::is_dev(),"portsBusy":system::busy(&self.plan,listeners.as_ref()),
          "sourceFound":!tauri::is_dev() && system::source().is_some()})
    }
    fn reconcile(&mut self, dir: &Path) {
        let Some(active) = &mut self.active else {
            return;
        };
        if !active.running.alive() {
            self.active = None;
            self.notice = match system::restore(dir) {
                Ok(true) => "托管进程已退出，请检查配置后重新启动".into(),
                Ok(false) => "托管进程已退出，检测到系统代理被外部修改，已保留外部设置".into(),
                Err(e) => format!("托管进程已退出。{e}"),
            };
        } else if (active.plan.system_proxy || active.plan.clear_proxy) && !system::owned(dir) {
            active.plan.system_proxy = false;
            active.plan.clear_proxy = false;
            self.notice = "系统代理已被外部更改，当前不再标记为已接管。".into();
        }
    }
    // Use only the running snapshot. A saved draft or refreshed subscription
    // must never be activated by a failed health check.
    fn recover(&mut self, app: &AppHandle, dir: &Path) -> Result<(), String> {
        let Some(active) = &mut self.active else {
            return Ok(());
        };
        if exiting(app) || !self.preference.auto_connect || !active.plan.tun {
            return Ok(());
        }
        #[cfg(windows)]
        if (app.state::<LinkClient>().busy)(app)
            || (active.plan.switch_enabled()
                && active.plan.linked() == Some(Link::Isp)
                && (app.state::<LinkClient>().protected)()
                && active.running.alive())
        {
            return Err("联动会话受保护，已暂停自动重建 TUN".into());
        }
        let now = Instant::now();
        if self
            .last_recovery
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(300))
        {
            return Err("TUN 短时间内重复异常，请手动检查网络".into());
        }
        if (active.plan.system_proxy || active.plan.clear_proxy)
            && !system::matches_plan(dir, &active.plan)
        {
            return Err("系统代理已变更，已暂停自动重建 TUN".into());
        }
        let plan = active.plan.clone();
        let cfg = active.config.clone();
        let ip = active.landing_ip;
        self.last_recovery = Some(now);
        self.stop_for(dir, Some(&plan))?;
        if exiting(app) {
            system::restore(dir)?;
            return Ok(());
        }
        if let Err(error) = self.launch(dir, plan, &cfg, ip) {
            system::restore(dir)?;
            return Err(error);
        }
        self.notice = "TUN 自检异常，已按原运行方案重建并通过自检".into();
        Ok(())
    }
    fn stop(&mut self, dir: &Path) -> Result<(), String> {
        if let Some(active) = &mut self.active {
            active.watch = None;
        }
        self.stop_for(dir, None)
    }
    fn stop_for(&mut self, dir: &Path, next: Option<&Plan>) -> Result<(), String> {
        let clean =
            next.is_some_and(|plan| system::matches_plan(dir, plan)) || system::restore(dir)?;
        if let Some(active) = &mut self.active {
            // If the host takes longer than the stop timeout, a late exit
            // must not be interpreted as a crash and undo the user's stop.
            active.watch = None;
            if let (Some(root), Ok(mut meter)) = (dir.parent(), active.meter.lock()) {
                meter.collect(root, active.running.connections());
            }
            active.running.stop()?;
        }
        self.active = None;
        self.startup_error = false;
        self.notice = if !clean {
            "系统代理已在外部修改，已保留外部设置".into()
        } else {
            String::new()
        };
        Ok(())
    }
    fn launch(
        &mut self,
        dir: &Path,
        plan: Plan,
        config: &Value,
        landing_ip: Option<std::net::IpAddr>,
    ) -> Result<(), String> {
        let mut live = config.clone();
        let rules = runtime::live::Session::prepare(dir, &mut live)?;
        let mut ipv6 = fallback::Session::prepare(&mut live, &plan)?;
        let exe = storage::exe(dir);
        let ports = [plan.port, plan.isp_port];
        let mut running = if plan.tun {
            tun::start(&exe, &mut live, ports)?
        } else {
            runtime::start(&exe, &live, false, ports)?
        };
        if (plan.system_proxy || plan.clear_proxy) && !system::matches_plan(dir, &plan) {
            if let Err(err) = system::apply(dir, &plan) {
                let _ = running.stop();
                return Err(err);
            }
        }
        if let Some(session) = &mut ipv6 {
            session.start();
        }
        self.active = Some(Active {
            meter: Default::default(),
            labels: self
                .source
                .as_ref()
                .and_then(|s| Pool::new(s).ok().map(|p| p.labels(s)))
                .unwrap_or_default()
                .into(),
            landing_ip,
            id: uuid::Uuid::new_v4(),
            watch: Some(tun::Watch::default()),
            ipv6,
            sample: startup::begin(plan.port),
            running,
            rules,
            plan,
            config: config.clone(),
        });
        Ok(())
    }

    fn activate(
        &mut self,
        dir: &Path,
        plan: Plan,
        cfg: &Value,
        app: &AppHandle,
        activation: Activation,
    ) -> Result<(), String> {
        activation.check_tls(&plan, cfg)?;
        if plan.system_proxy || plan.clear_proxy {
            system::preflight()?;
        }
        let previous = self
            .active
            .as_ref()
            .map(|a| (a.plan.clone(), a.config.clone(), a.landing_ip));
        if system::busy(&plan, previous.as_ref().map(|p| &p.0)) {
            return Err("端口被外部进程占用，请修改入口端口".into());
        }
        if exiting(app) {
            return Err(BUSY.into());
        }
        self.stop_for(dir, Some(&plan))?;
        let landing_ip = self.source.as_ref().and_then(|s| s.landing_ip(cfg));
        let result = self
            .launch(dir, plan.clone(), cfg, landing_ip)
            .and_then(|_| {
                if exiting(app) {
                    return Err(BUSY.into());
                }
                storage::save(&dir.join(storage::PLAN), &plan)
            });
        if let Err(e) = result {
            #[cfg(windows)]
            let provider_switch = (app.state::<LinkClient>().busy)(app);
            #[cfg(target_os = "macos")]
            let provider_switch = false;
            let rollback = previous
                .as_ref()
                .filter(|(old, _, _)| !exiting(app) && (!old.tun || provider_switch));
            self.stop_for(dir, rollback.map(|(old, _, _)| old))?;
            if let Some((old, old_cfg, ip)) =
                previous.filter(|(old, _, _)| !exiting(app) && !old.tun)
            {
                let restored = self.launch(dir, old, &old_cfg, ip).is_ok();
                if !restored {
                    system::restore(dir)?;
                }
                return Err(format!(
                    "{e}。{}",
                    if restored {
                        "已恢复先前的受管代理"
                    } else {
                        "未能恢复先前代理"
                    }
                ));
            }
            return Err(e);
        }
        self.startup_error = false;
        self.last_recovery = None;
        self.plan = plan;
        self.missing = Value::Null;
        Ok(())
    }

    fn edit_live(&mut self, dir: &Path, action: &str, edit: Plan) -> Result<String, String> {
        let source = self.source.as_ref().ok_or(NO_SOURCE)?;
        let merge = |plan: &mut Plan| match action {
            "ispBypass" => plan.isp_bypass = edit.isp_bypass,
            "node" | "isp" => {
                if action == "node" {
                    plan.node.clone_from(&edit.node)
                } else {
                    plan.isp.clone_from(&edit.isp)
                }
                plan.accept_insecure = edit.accept_insecure;
            }
            "routeMode" => plan.route_mode.clone_from(&edit.route_mode),
            "ipv6Mode" => plan.ipv6_mode = edit.ipv6_mode,
            "domains" => plan.domains.clone_from(&edit.domains),
            "baseRules" => plan.base_rules.clone_from(&edit.base_rules),
            "apps" => plan.apps.clone_from(&edit.apps),
            _ => unreachable!(),
        };
        let mut saved = self.plan.clone();
        merge(&mut saved);
        if action == "ispBypass" {
            // Use only the loaded selectors. A pending subscription or landing
            // change must not prevent emergency switching or alter the return path.
            let persist = || storage::save(&dir.join(storage::PLAN), &saved);
            if let Some(active) = &mut self.active {
                let mut applied = active.plan.clone();
                merge(&mut applied);
                let cfg = json!({"outbounds":[isp_selector(saved.isp_bypass)]});
                active.update(dir, applied, &cfg, action, persist)?;
            } else {
                persist()?;
            }
            self.plan = saved;
            return Ok(match (self.plan.isp_bypass, self.active.is_some()) {
                (true, true) => "ISP 已熔断。禁止回退的规则仍使用 ISP，其他 ISP 流量已切到 Proxy。",
                (false, true) => "已取消熔断，恢复原 ISP 分流。",
                (true, false) => "已保存熔断设置。启动后仅禁止回退的规则继续使用 ISP。",
                (false, false) => "已取消熔断，启动后沿用原 ISP 分流。",
            }
            .into());
        }
        system::normalize(&mut saved)?;
        let persist = || storage::save(&dir.join(storage::PLAN), &saved);
        // The running core already validated the pool. Avoid launching even
        // a separate check process on the common node-switch path.
        if matches!(action, "node" | "isp") {
            let cfg = json!({"outbounds": Pool::new(source)?.compile(&saved)?});
            Activation::Explicit.check_tls(&saved, &cfg)?;
            let active = self.active.as_mut().ok_or("代理已停止，请刷新状态")?;
            let mut applied = active.plan.clone();
            merge(&mut applied);
            active.update(dir, applied, &cfg, action, persist)?;
            self.plan = saved;
            return Ok("线路已切换，新连接使用新出口。".into());
        }
        let cfg = compile(source, &saved)?;
        let exe = storage::exe(dir);
        fallback::check(&exe, &cfg, &saved)?;
        let notice = if let Some(active) = &mut self.active {
            let mut applied = active.plan.clone();
            merge(&mut applied);
            system::normalize(&mut applied)?;
            // A pending node change or subscription refresh must never be
            // activated by a rule edit. Only the inline predicates are copied.
            let mut candidate = applied.clone();
            candidate.node.clone_from(&saved.node);
            candidate.isp.clone_from(&saved.isp);
            let other;
            let next = if candidate == saved {
                &cfg
            } else {
                other = compile(source, &candidate)?;
                fallback::check(&exe, &other, &candidate)?;
                &other
            };
            active.update(dir, applied, next, action, persist)?;
            if action == "ipv6Mode" {
                "IPv6 设置已更新。"
            } else if action == "routeMode" {
                "路由模式已切换，新连接生效。"
            } else if action == "domains" && active.plan.route_mode != "rule" {
                "已保存。当前常规入口未开启规则分流。"
            } else {
                "规则已更新，新连接立即生效。"
            }
        } else {
            persist()?;
            "已保存，启动代理后生效。"
        };
        self.plan = saved;
        Ok(notice.into())
    }

    fn connect_on_open(&mut self, app: &AppHandle, dir: &Path) -> Result<(), String> {
        if !self.starting || self.active.is_some() || exiting(app) {
            return Ok(());
        }
        self.starting = false;
        let Some(plan) = self.preference.plan(&self.plan) else {
            return Ok(());
        };
        #[cfg(windows)]
        if (app.state::<LinkClient>().busy)(app) {
            return Err("联动应用正在切换，未自动更改代理".into());
        }
        let cfg = compile(self.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
        fallback::check(&storage::exe(dir), &cfg, &plan)?;
        self.activate(dir, plan, &cfg, app, Activation::AutoConnect)?;
        self.notice.clear();
        Ok(())
    }
}

pub(crate) fn monitor_usage(app: AppHandle) {
    let Ok(root) = app.path().app_local_data_dir() else {
        return;
    };
    thread::spawn(move || {
        while !app
            .state::<oc::Controller>()
            .finished
            .load(Ordering::SeqCst)
        {
            if exiting(&app) {
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            let controller = app.state::<Controller>();
            if let Ok(mut state) = controller.0.try_lock() {
                if let Some(active) = state.active.as_mut() {
                    let meter = active.meter.clone();
                    let snapshot = active.running.connections();
                    if let Ok(mut tracker) = meter.lock() {
                        // Keep disk work outside the controller lock. The meter lock
                        // serializes this snapshot with the final one at core shutdown.
                        drop(state);
                        tracker.collect(&root, snapshot);
                    };
                }
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
}

pub(crate) fn usage_status(app: &AppHandle) -> Value {
    let ready = app
        .try_state::<crate::api::Availability>()
        .is_some_and(|s| s.0);
    let control = app.state::<Controller>();
    let Ok(state) = control.0.lock() else {
        return json!({"status":"busy","apiReady":ready});
    };
    let Some(active) = &state.active else {
        return json!({"status":if state.starting{"starting"}else{"stopped"},"apiReady":ready});
    };
    let Ok(meter) = active.meter.lock() else {
        return json!({"status":"busy","apiReady":ready});
    };
    json!({"status":if meter.error.is_some(){"error"}else if meter.last==0{"starting"}else{"running"},
       "sampledAt":meter.last,"warning":meter.error,"apiReady":ready})
}

pub(crate) fn clear_usage(app: &AppHandle) -> Result<(), String> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.lock().map_err(|_| BUSY)?;
    let root = app.path().app_local_data_dir().map_err(|_| DIR)?;
    if let Some(active) = state.active.as_mut() {
        let mut meter = active.meter.lock().map_err(|_| BUSY)?;
        meter.collect(&root, active.running.connections());
        if let Some(error) = meter.error {
            return Err(error.into());
        }
    }
    super::usage::clear(&root).map_err(Into::into)
}

// No reconciliation, probes, credentials or live writes from the read API.
pub(crate) fn inspect(app: Option<&AppHandle>, dir: &Path) -> Result<Value, String> {
    fn export(state: &State, online: bool) -> Value {
        let mut v = if online {
            state.view(String::new())
        } else {
            json!({"plan":state.plan,"active":null,"running":null,"autoConnect":state.preference.auto_connect,
                "catalog":state.source.as_ref().map(|s|&s.catalog)})
        };
        if let Some(fields) = v.as_object_mut() {
            fields.remove("notice");
        }
        v["configured"] = json!(state.source.is_some());
        v["subscriptions"] = json!([]);
        v["landings"] = json!([]);
        if let Some(source) = &state.source {
            v["final"] = source.template["route"]["final"].clone();
            let groups = subscriptions::list(source);
            v["subscriptions"]=Value::Array(groups.as_array().into_iter().flatten().enumerate().map(|(i,g)|
                json!({"name":source.catalog["groups"][i],"enabled":g["enabled"],"count":g["count"]})).collect());
            let entries =
                source.landing_list(state.active.as_ref().map(|a| (&a.config, a.landing_ip)));
            v["landings"]=Value::Array(source.catalog["landings"].as_array().into_iter().flatten().map(|l|{
                let entry=entries["entries"].as_array().and_then(|list|list.iter().find(|e|e["id"]==l["id"]));
                json!({"name":l["name"],"primary":l["primary"],"live":entry.map(|e|&e["live"]),
                    "authenticated":entry.map(|e|&e["auth"]),"hasExpectedIp":entry.is_some_and(|e|e["expectedIp"].is_string())})
            }).collect());
        }
        v
    }
    if let Some(app) = app {
        let control = app.state::<Controller>();
        let mut state = control.0.lock().map_err(|_| BUSY)?;
        state.init(dir);
        return Ok(export(&state, true));
    }
    let mut state = State::default();
    if dir.join(storage::PROFILE).exists() {
        state.load(dir)?
    }
    state.preference = startup::Preference::load(dir)?;
    Ok(export(&state, false))
}

pub fn handle(
    app: &AppHandle,
    action: &str,
    plan: Option<Plan>,
    group: Option<Value>,
) -> Result<Value, String> {
    let controller = app.state::<Controller>();
    let mut state = if matches!(
        action,
        "view" | "status" | "summary" | "topology" | "subscriptions" | "landingList" | "testLines"
    ) {
        controller.0.lock().map_err(|_| BUSY)?
    } else {
        controller.0.try_lock().map_err(|_| BUSY)?
    };
    if tauri::is_dev() {
        return match action {
            "view" | "status" => Ok(state.view(DEV.into())),
            "summary" => Ok(Value::Null),
            _ => Err(DEV.into()),
        };
    }
    if exiting(app) {
        return Err(BUSY.into());
    }
    if action == "topology" {
        let Some(active) = state.active.as_mut() else {
            return Ok(
                json!({"status": if state.starting { "starting" } else { "stopped" }, "flows":[]}),
            );
        };
        let body = active.running.connections()?;
        let plan = active.plan.clone();
        let labels = active.labels.clone();
        drop(state);
        return super::topology::snapshot(&body, &plan, &labels);
    }
    if action == "summary" {
        return Ok(
            json!({"running":state.active.is_some(),"starting":state.starting,
            "startupError":state.startup_error,"google":state.active.as_ref().and_then(|a|a.sample.get())}),
        );
    }
    #[cfg(windows)]
    if !matches!(
        action,
        "view" | "status" | "folder" | "subscriptions" | "landingList"
    ) && (app.state::<LinkClient>().busy)(app)
    {
        return Err("联动应用正在检查或切换网络，请稍后操作".into());
    }
    let dir = root(app)?;
    state.init(&dir);
    // Let the monitor handle a crashed TUN even if a status poll wins the race.
    if !matches!(action, "view" | "status")
        || !state.preference.auto_connect
        || !state.active.as_ref().is_some_and(|a| a.plan.tun)
    {
        state.reconcile(&dir);
    }
    if state.starting && !matches!(action, "view" | "status" | "disableStartup") {
        return Err("sing-box 正在自动连接，请稍后再操作".into());
    }
    let mut notice = String::new();
    match action {
        "landingList" => {
            return Ok(state
                .source
                .as_ref()
                .ok_or(NO_SOURCE)?
                .landing_list(state.active.as_ref().map(|a| (&a.config, a.landing_ip))));
        }
        "saveLanding" | "useLanding" | "deleteLanding" => {
            let (mut source, _) = storage::load(&dir)?;
            let active = state.active.as_ref().map(|a| &a.config);
            source.change_landing(action, group.ok_or("缺少 ISP 地址信息")?, active)?;
            let cfg = compile(&source, &state.plan)?;
            runtime::check(&storage::exe(&dir), &cfg)?;
            let missing = if let Some(running) = active {
                Pool::new(&source)?.missing(running)
            } else {
                Value::Null
            };
            storage::save(&dir.join(storage::PROFILE), &source)?;
            state.source = Some(source);
            state.missing = missing;
            state.notice.clear();
            notice =
                if state.active.is_some() && unavailable(&state.missing, "isp", &state.plan.isp) {
                    "已保存。点击下方「应用并重启」使新 ISP 地址生效，当前连接保持不变。"
                } else if action == "useLanding" {
                    "已选定 ISP 地址。"
                } else if action == "deleteLanding" {
                    "已删除 ISP 地址。"
                } else {
                    "已保存 ISP 地址。"
                }
                .into();
        }
        "testLines" => {
            #[derive(serde::Deserialize)]
            struct Selection {
                landing: Option<String>,
                ids: Vec<String>,
            }
            let selection: Selection = serde_json::from_value(group.ok_or("请选择测试线路")?)
                .map_err(|_| "测试参数无效")?;
            let source = state.source.as_ref().ok_or(NO_SOURCE)?;
            let (out, targets) =
                source.probe_paths(&selection.ids, selection.landing.as_deref())?;
            let dns = runtime::ProbeDns::from_template(&source.template);
            drop(state);
            let results =
                runtime::probe_lines(&storage::exe(&dir), out, &targets, dns, startup::https)?;
            return Ok(json!(results));
        }
        "view" | "status" => {}
        "enableStartup" | "disableStartup" => {
            let enable = action == "enableStartup";
            if enable && state.source.is_none() {
                return Err(NO_SOURCE.into());
            }
            state.preference.save(&dir, enable)?;
            if let Some(active) = state.active.as_mut() {
                active.watch = Some(tun::Watch::default());
            }
            if !enable {
                state.starting = false
            }
            notice = if enable {
                "已开启自动连接，下次打开 NetDock 时沿用已保存的方案。线路跳过证书验证时仅提示，不阻止自动连接。"
            } else {
                "已关闭启动时自动连接，当前连接不受影响。"
            }
            .into();
        }
        "ping" => {
            let active = state.active.as_mut().ok_or("请先启动代理")?;
            active.sample = startup::begin(active.plan.port);
        }
        "subscriptions" => return Ok(subscriptions::list(state.source.as_ref().ok_or(NO_SOURCE)?)),
        "folder" => {
            fs::create_dir_all(&dir).map_err(|_| DIR)?;
            #[cfg(windows)]
            let browser =
                PathBuf::from(std::env::var_os("SystemRoot").ok_or(DIR)?).join("explorer.exe");
            #[cfg(target_os = "macos")]
            let browser = "/usr/bin/open";
            Command::new(browser).arg(&dir).spawn().map_err(|_| DIR)?;
        }
        "import" | "choose" | "reload" if state.active.is_some() => return Err(OFF.into()),
        "import" | "choose" => {
            #[cfg(target_os = "macos")]
            let origin = if action == "choose" {
                let access = app.state::<BindingAccess>();
                let _lock = access.0.try_lock().map_err(|_| BUSY)?;
                let Some(path) = bindings::choose_folder()? else {
                    let mut view = state.view("已取消选择，配置未变更".into());
                    view["cancelled"] = json!(true);
                    return Ok(view);
                };
                path
            } else {
                system::source().ok_or("请选择本机配置目录")?
            };
            #[cfg(windows)]
            let origin = if action == "choose" {
                let access = app.state::<BindingAccess>();
                let _lock = access.0.try_lock().map_err(|_| BUSY)?;
                let Some(path) = bindings::choose_file(
                    app,
                    "选择配置来源 v2rayN.exe",
                    "v2rayN.exe\0v2rayN.exe\0\0",
                )?
                else {
                    let mut view = state.view("已取消选择，配置未变更".into());
                    view["cancelled"] = json!(true);
                    return Ok(view);
                };
                bindings::check_local_file(&path)?;
                if !path
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case("v2rayN.exe"))
                {
                    return Err("请选择 v2rayN.exe".into());
                }
                path.parent().ok_or(NO_SOURCE)?.to_owned()
            } else {
                system::source().ok_or("未找到运行中的 v2rayN，请手动选择原程序")?
            };
            #[cfg(windows)]
            let (source, defaults) = {
                let source = storage::prepare(&origin, &dir)?;
                let defaults = storage::initial(&source)?;
                (source, defaults)
            };
            #[cfg(target_os = "macos")]
            let (source, mut defaults) = storage::migrate(&origin, &dir)?;
            #[cfg(target_os = "macos")]
            system::normalize(&mut defaults)?;
            let config = compile(&source, &defaults)?;
            runtime::check(&storage::exe(&dir), &config)?;
            storage::commit(&dir, &source, &defaults)?;
            state.plan = defaults;
            state.source = Some(source);
            state.notice.clear();
            notice = format!(
                "已导入并通过内核检查。入口 {} / {}，系统代理和 TUN 默认关闭。",
                state.plan.port, state.plan.isp_port
            );
        }
        "reload" => {
            let (source, next) = storage::load(&dir)?;
            let cfg = compile(&source, &next)?;
            runtime::check(&storage::exe(&dir), &cfg)?;
            state.source = Some(source);
            state.plan = next;
            state.notice.clear();
        }
        "refresh" | "updateOne" | "editGroup" | "editAndRefresh" => {
            let (mut source, mut saved) = storage::load(&dir)?;
            let edit = matches!(action, "editGroup" | "editAndRefresh");
            let id = if edit {
                let id = subscriptions::edit(&mut source, group.ok_or("缺少订阅信息")?)?;
                storage::save(&dir.join(storage::PROFILE), &source)?;
                state.source = Some(source.clone());
                notice = "订阅分组已保存。".to_owned();
                id
            } else if action == "updateOne" {
                group
                    .as_ref()
                    .and_then(|g| g["id"].as_str())
                    .ok_or("请选择订阅分组")?
                    .to_owned()
            } else {
                String::new()
            };
            if action != "editGroup" {
                let updated = (|| -> Result<String, String> {
                    let msg = if action == "refresh" {
                        subscriptions::refresh(&mut source)?
                    } else {
                        subscriptions::refresh_one(&mut source, &id)?
                    };
                    if exiting(app) {
                        return Err(BUSY.into());
                    }
                    let cfg = compile(&source, &saved)?;
                    let missing = if let Some(active) = &state.active {
                        Pool::new(&source)?.missing(&active.config)
                    } else {
                        Value::Null
                    };
                    runtime::check(&storage::exe(&dir), &cfg)?;
                    if unavailable(&missing, "node", &saved.node)
                        || unavailable(&missing, "isp", &saved.isp)
                        || state.active.is_none()
                    {
                        saved.accept_insecure = false;
                    }
                    storage::commit(&dir, &source, &saved)?;
                    state.source = Some(source);
                    state.plan = saved;
                    state.missing = missing;
                    Ok(msg)
                })();
                match updated {
                    Ok(msg) => notice.push_str(&msg),
                    Err(e) if edit => notice.push_str(&format!("更新失败，原节点未变更。{e}")),
                    Err(e) => return Err(e),
                }
            }
            state.notice.clear();
        }
        "domains" | "baseRules" | "apps" | "node" | "isp" | "ispBypass" | "routeMode"
        | "ipv6Mode" => {
            notice = state.edit_live(&dir, action, plan.ok_or("缺少规则")?)?;
        }
        "check" | "save" | "start" | "apply" => {
            let mut plan = plan.ok_or("缺少代理方案")?;
            // A stale settings draft cannot cancel the independent switch.
            plan.isp_bypass = state.plan.isp_bypass;
            system::normalize(&mut plan)?;
            let cfg = compile(state.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
            fallback::check(&storage::exe(&dir), &cfg, &plan)?;
            match action {
                "save" => {
                    storage::save(&dir.join(storage::PLAN), &plan)?;
                    state.plan = plan;
                }
                "start" | "apply" => {
                    let restart = state.needs_restart(&plan);
                    if state.active.is_some() && !restart {
                        Activation::Explicit.check_tls(&plan, &cfg)?;
                        let active = state.active.as_mut().unwrap();
                        active.update(&dir, plan.clone(), &cfg, "apply", || {
                            storage::save(&dir.join(storage::PLAN), &plan)
                        })?;
                        state.plan = plan;
                        notice = "设置已应用，现有连接保持不变。".into();
                    } else {
                        if action == "apply" {
                            return Err("当前内核无法直接应用这些设置，请刷新状态".into());
                        }
                        state.activate(&dir, plan, &cfg, app, Activation::Explicit)?;
                    }
                    state.notice.clear();
                }
                _ => notice = "内核配置检查通过。尚未测试远端连接或 TUN 驱动。".into(),
            }
        }
        "test" => {
            let active = state.active.as_mut().ok_or("请先启动托管代理")?;
            active.sample = startup::begin(active.plan.port);
            notice = probe(&active.plan, active.landing_ip);
            state.reconcile(&dir);
        }
        "stop" => state.stop(&dir)?,
        _ => return Err("不支持的 sing-box 操作".into()),
    }
    Ok(state.view(notice))
}

pub fn monitor(app: AppHandle) {
    if tauri::is_dev() {
        return;
    }
    let Ok(dir) = root(&app) else { return };
    let mut auto_plan = None;
    if let Ok(mut state) = app.state::<Controller>().0.lock() {
        let restored = system::restore(&dir);
        match startup::Preference::load(&dir) {
            Ok(p) => state.preference = p,
            Err(e) => {
                state.notice = e;
                state.startup_error = true;
            }
        }
        match restored {
            Err(e) => {
                state.notice = e;
                state.startup_error = true;
            }
            Ok(false) => {
                state.notice = "检测到外部系统代理变更，未覆盖现有设置".into();
                state.startup_error = true;
            }
            Ok(true) if state.preference.auto_connect => {
                state.init(&dir);
                if state.source.is_some() {
                    state.starting = true;
                    auto_plan = Some(state.plan.tun);
                } else {
                    state.startup_error = true;
                    if state.notice.is_empty() {
                        state.notice = NO_SOURCE.into();
                    }
                }
            }
            _ => {}
        }
    }
    thread::spawn(move || {
        // Managed means the CLI launched, not that the split routes exist.
        // Wait outside the controller lock for two matching OC snapshots.
        if let Some(tun) = auto_plan {
            let mut previous = None;
            for _ in 0..100 {
                if exiting(&app) {
                    return;
                }
                match oc::report(&app.state::<oc::Controller>(), false).map(|r| r.phase) {
                    Ok(oc::Phase::Managed | oc::Phase::External) => {
                        let current = system::vpn_routes(tun)
                            .ok()
                            .filter(|v| v.split_ready)
                            .map(|v| v.office);
                        if current.is_some() && current == previous {
                            break;
                        }
                        previous = current;
                    }
                    Ok(oc::Phase::Checking | oc::Phase::Starting) | Err(_) => previous = None,
                    Ok(_) => break,
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
        let c = app.state::<Controller>();
        if let Ok(mut state) = c.0.lock() {
            if let Err(e) = state.connect_on_open(&app, &dir) {
                state.startup_error = true;
                state.notice = format!("自动连接未完成：{e}");
            }
        }
        // A standalone UAC prompt must not block proxy recovery or hold the controller lock.
        #[cfg(windows)]
        {
            let startup_app = app.clone();
            thread::spawn(move || {
                if exiting(&startup_app) {
                    return;
                }
                if let Err(warning) = super::ipv6::reconcile_on_open(auto_plan == Some(true)) {
                    let controller = startup_app.state::<Controller>();
                    if let Ok(mut state) = controller.0.lock() {
                        if state.notice.is_empty() {
                            state.notice = warning.into();
                        }
                    };
                }
            });
        }
        loop {
            thread::sleep(Duration::from_secs(2));
            if exiting(&app) {
                continue;
            }
            monitor_tun(&app, c.inner(), &dir);
        }
    });
}

fn monitor_tun(app: &AppHandle, controller: &Controller, dir: &Path) {
    let Ok(mut state) = controller.0.try_lock() else {
        return;
    };
    let auto = state.preference.auto_connect;
    let Some(active) = state.active.as_mut() else {
        return;
    };
    if auto && active.plan.tun && active.watch.is_some() {
        let failed = if active.running.alive() {
            if !active.watch.as_mut().is_some_and(|w| w.due(Instant::now())) {
                state.reconcile(dir);
                return;
            }
            // Do not hold the controller across socket timeouts. Discard
            // results after stop, replacement, node change or opt-out.
            let id = active.id;
            let ports = [active.plan.port, active.plan.isp_port];
            drop(state);
            let ok = tun::check(ports);
            let Ok(current) = controller.0.try_lock() else {
                return;
            };
            state = current;
            if !state.preference.auto_connect || exiting(app) {
                return;
            }
            let Some(active) = state.active.as_mut().filter(|a| a.id == id) else {
                return;
            };
            let Some(watch) = &mut active.watch else {
                return;
            };
            !active.running.alive() || watch.failed(ok)
        } else {
            true
        };
        if failed {
            if let Err(e) = state.recover(app, dir) {
                state.reconcile(dir);
                state.startup_error = state.active.is_none();
                state.notice = format!("TUN 自动恢复未完成：{e}");
                return;
            }
        }
    }
    state.reconcile(dir);
}

pub fn shutdown(app: &AppHandle) -> Result<(), &'static str> {
    if tauri::is_dev() {
        return Ok(());
    }
    let c = app.state::<Controller>();
    let mut state = c.0.lock().map_err(|_| BUSY)?;
    state
        .stop(&root(app).map_err(|_| DIR)?)
        .map_err(|_| "尚未完成代理清理")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn isp_bypass_roundtrip_preserves_saved_rules_and_ignores_drafts() {
        let dir = std::env::temp_dir().join(format!("netdock-isp-{}", uuid::Uuid::new_v4()));
        let mut legacy = json!(Plan::default());
        legacy.as_object_mut().unwrap().remove("ispBypass");
        let mut original: Plan = serde_json::from_value(legacy).unwrap();
        assert!(!original.isp_bypass);
        original.isp = "two".into();
        original.domains.push(super::super::DomainRule {
            kind: "suffix".into(),
            suffix: "site.invalid".into(),
            target: "isp".into(),
            enabled: true,
        });
        original.tun = true;
        let mut state = State {
            plan: original.clone(),
            source: Some(import::tests::profile()),
            ..Default::default()
        };
        for enabled in [true, false] {
            let edit = Plan {
                isp_bypass: enabled,
                ..Default::default()
            };
            state.edit_live(&dir, "ispBypass", edit).unwrap();
            let saved: Plan = storage::read(&dir.join(storage::PLAN)).unwrap();
            let mut expected = original.clone();
            expected.isp_bypass = enabled;
            assert!(saved == expected && state.plan == expected);
        }
        fs::remove_file(dir.join(storage::PLAN)).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[ignore = "in-memory local profile with an alternative documentation IP, check only"]
    fn local_landing_selection() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (mut source, plan) = storage::load(&dir)?;
        let active = compile(&source, &plan)?;
        let primary = source.catalog["landings"][0]["id"].clone();
        source.change_landing(
            "saveLanding",
            json!({"id":"","server":"192.0.2.21",
            "name":"Fixture","port":1080,"username":"","password":"","clearAuth":false}),
            Some(&active),
        )?;
        assert!(!unavailable(
            &Pool::new(&source)?.missing(&active),
            "isp",
            &plan.isp
        ));
        let alt = source.landing_list(Some((&active, source.landing_ip(&active))))["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["server"] == "192.0.2.21")
            .unwrap()["id"]
            .clone();
        source.change_landing("useLanding", json!({"id":alt}), Some(&active))?;
        let check = compile(&source, &plan)?;
        runtime::check(&storage::exe(&dir), &check)?;
        let pool = Pool::new(&source)?;
        assert!(unavailable(&pool.missing(&active), "isp", &plan.isp));
        assert!(!unavailable(&pool.missing(&check), "isp", &plan.isp));
        let paths: Vec<_> = check["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["type"] == "socks")
            .collect();
        assert_eq!(paths.len(), source.catalog["isp"].as_array().unwrap().len());
        assert!(paths
            .iter()
            .all(|o| o["server"] == "192.0.2.21" && o["detour"].is_string()));
        source.change_landing("useLanding", json!({"id":primary}), Some(&active))?;
        assert!(!unavailable(
            &Pool::new(&source)?.missing(&active),
            "isp",
            &plan.isp
        ));
        Ok(())
    }

    #[test]
    #[ignore = "check pinned gateway exits using isolated loopback listeners only"]
    fn local_gateway_exits() -> Result<(), String> {
        use std::net::TcpListener;
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let exe = storage::exe(&dir);
        let (mut source, saved) = storage::load(&dir)?;
        let entries = source.landing_list(None);
        let mut count = 0;
        for entry in entries["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["expectedIp"].is_string())
        {
            source.change_landing("useLanding", json!({"id":entry["id"]}), None)?;
            let mut plan = saved.clone();
            plan.isp_bypass = false;
            runtime::check(&exe, &compile(&source, &plan)?)?;
            plan.tun = false;
            plan.routing = Some(Default::default());
            plan.system_proxy = false;
            plan.clear_proxy = false;
            let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
            let (a, b) = (bind(), bind());
            plan.port = a.local_addr().unwrap().port();
            plan.isp_port = b.local_addr().unwrap().port();
            let cfg = compile(&source, &plan)?;
            let ip = source.landing_ip(&cfg).ok_or("missing pin")?;
            assert_eq!(entry["expectedIp"], ip.to_string());
            drop((a, b));
            let mut running = runtime::start(&exe, &cfg, false, [plan.port, plan.isp_port])?;
            thread::sleep(Duration::from_secs(4));
            let ms = startup::https(plan.isp_port);
            let matched = system::trace(plan.isp_port, saved.region()) == Some((ip, true));
            running.stop()?;
            println!(
                "gateway port={} https_ms={ms:?} pinned_exit={matched}",
                entry["port"]
            );
            assert!(matched && ms.is_some());
            count += 1;
        }
        assert!(count > 0);
        Ok(())
    }

    #[test]
    #[ignore = "isolated Google 204 through local proxy nodes and fixed ISP, no live changes"]
    fn local_line_probes() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (source, plan) = storage::load(&dir)?;
        let id = source.catalog["isp"][0]["id"].as_str().unwrap().to_owned();
        let primary = source.catalog["landings"][0]["id"].as_str().unwrap();
        let sample = |ids: &[String], landing| {
            let (out, targets) = source.probe_paths(ids, landing)?;
            let dns = runtime::ProbeDns::from_template(&source.template);
            runtime::probe_lines(&storage::exe(&dir), out, &targets, dns, startup::https)
        };
        let proxy = if plan.node.is_empty() {
            source.catalog["defaultNode"].as_str().unwrap().to_owned()
        } else {
            plan.node
        };
        let mut ids = vec![proxy];
        if ids[0] != id {
            ids.push(id.clone());
        }
        let normal = sample(&ids, None)?;
        let fixed = sample(&[id], Some(primary))?;
        let auto = sample(&[String::new()], Some(primary))?;
        println!("HTTPS ms: proxy={normal:?} ISP={fixed:?} auto={auto:?}");
        assert_eq!(normal.len(), ids.len());
        assert_eq!(fixed.len(), 1);
        assert_eq!(auto.len(), 1);
        Ok(())
    }

    #[test]
    #[ignore = "local saved node and real Google probe on isolated ports, no Windows proxy or TUN changes"]
    fn startup_google_isolated() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (source, mut saved) = storage::load(&dir)?;
        saved.accept_insecure = false;
        let settings = startup::Preference { auto_connect: true };
        let mut plan = settings.plan(&saved).unwrap();
        assert_eq!(plan.system_proxy, saved.system_proxy);
        assert!(plan.node == saved.node && plan.isp == saved.isp);
        // Leave the desktop's current two listeners and WinINet configuration alone.
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        plan.port = a.local_addr().unwrap().port();
        plan.isp_port = b.local_addr().unwrap().port();
        plan.tun = false;
        plan.routing = Some(Default::default());

        plan.system_proxy = false;
        plan.clear_proxy = false;
        let cfg = compile(&source, &plan)?;
        Activation::AutoConnect.check_tls(&plan, &cfg)?;
        let exe = storage::exe(&dir);
        runtime::check(&exe, &cfg)?;
        drop((a, b));
        let mut state = State::default();
        state.launch(&dir, plan, &cfg, source.landing_ip(&cfg))?;
        let mut active = state.active.take().unwrap();
        for _ in 0..150 {
            if active.sample.get().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        active.running.stop()?;
        let sample = active.sample.get().ok_or("probe timed out")?;
        println!(
            "www.google.com ping={} proxy HTTPS latency(ms)={:?}",
            sample.ping, sample.https_ms
        );
        assert!(sample.https_ms.is_some() && sample.at > 0);
        Ok(())
    }
    #[test]
    #[ignore = "opt-in OC handshake through isolated listeners, no system changes or HTTP requests"]
    fn local_office_routing() -> Result<(), String> {
        use std::{
            io::{Read, Write},
            net::{TcpListener, TcpStream, ToSocketAddrs},
        };
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let host = std::env::var("NETDOCK_OC_TEST_HOST").map_err(|_| "missing test host")?;
        let ip = (host.as_str(), 443)
            .to_socket_addrs()
            .map_err(|_| "local DNS failed")?
            .find(|a| a.is_ipv4())
            .ok_or("no IPv4")?
            .ip()
            .to_string();
        let exe = storage::exe(&dir);
        let (source, mut plan) = storage::load(&dir)?;
        for link in [Link::Isp, Link::Normal] {
            if plan.switch_enabled() {
                change_link(&mut plan, link)?;
            }
            plan.system_proxy = true;
            plan.clear_proxy = false;
            let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
            let (a, b) = (bind(), bind());
            plan.port = a.local_addr().unwrap().port();
            plan.isp_port = b.local_addr().unwrap().port();
            let ports = [plan.port, plan.isp_port];
            let mut cfg = compile(&source, &plan)?;
            runtime::check(&exe, &cfg)?;
            // Only the early OC rules and bound dialers may run. A miss must
            // fail locally, never contact a real proxy or start another TUN.
            let oc = |r: &Value| r["outbound"].as_str().is_some_and(|s| s.starts_with("oc-"));
            let rules = cfg["route"]["rules"].as_array_mut().unwrap();
            let start = rules
                .iter()
                .position(|r| r["action"] == "resolve" && r["server"] == "oc-local")
                .ok_or("missing OC resolver")?;
            assert_eq!(start, 2);
            assert_eq!(rules[0]["action"], "hijack-dns");
            assert_eq!(rules[1], udp_reentry_guard());
            let end = start + 1 + rules[start + 1..].iter().take_while(|r| oc(r)).count();
            rules.truncate(end);
            rules.push(json!({"network":"tcp","action":"reject"}));
            rules[start] = json!({"domain":[host],"action":"resolve","server":"oc-local"});
            cfg["route"] = json!({"auto_detect_interface":true,"rules":rules});
            cfg["outbounds"]
                .as_array_mut()
                .unwrap()
                .retain(|o| o["tag"].as_str().unwrap().starts_with("oc-"));
            cfg["dns"] = json!({"servers":[{"type":"local","tag":"oc-local"}]});
            cfg["inbounds"]
                .as_array_mut()
                .unwrap()
                .retain(|i| i["type"] == "mixed");
            if link == Link::Normal {
                cfg["inbounds"][0]["tag"] = json!("app-tun");
            }
            drop((a, b));
            let mut running = runtime::start(&exe, &cfg, false, ports)?;
            let tls = native_tls::TlsConnector::new().map_err(|_| "TLS setup failed")?;
            for addr in [
                (std::net::Ipv4Addr::LOCALHOST, ports[0]),
                (std::net::Ipv4Addr::LOCALHOST, ports[1]),
                (system::MANAGED_IP, ports[0]),
            ] {
                for target in [&host, &ip] {
                    let mut socket = TcpStream::connect(addr).map_err(|_| "listener error")?;
                    socket
                        .set_read_timeout(Some(Duration::from_secs(8)))
                        .unwrap();
                    write!(
                        socket,
                        "CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n\r\n"
                    )
                    .unwrap();
                    let mut response = Vec::new();
                    while !response.ends_with(b"\r\n\r\n") && response.len() < 4096 {
                        let mut b = [0];
                        socket.read_exact(&mut b).map_err(|_| "no CONNECT reply")?;
                        response.push(b[0]);
                    }
                    assert!(response.starts_with(b"HTTP/1.1 200"));
                    tls.connect(&host, socket)
                        .map_err(|_| "OC TLS handshake failed")?;
                }
            }
            running.stop()?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "pinned core with two local IPv6 UDP listeners, no adapter changes"]
    fn local_udp_reentry() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        runtime::test_udp_relay(&storage::exe(&dir), udp_reentry_guard())
    }

    #[test]
    fn auto_connect_resumes_unconfirmed_isp_pool_without_granting_manual_consent() {
        let cfg = json!({"outbounds":[
            {"tag":"proxy","type":"selector","default":"verified"},
            {"tag":"verified","tls":{"insecure":false}},
            {"tag":"isp","type":"selector","default":"auto"},
            {"tag":"auto","type":"urltest","outbounds":["verified","path"]},
            {"tag":"path","detour":"hop"},
            {"tag":"hop","tls":{"insecure":true}}
        ]});
        let prefs = startup::Preference { auto_connect: true };
        let mut plan = prefs.plan(&Plan::default()).unwrap();
        Activation::AutoConnect.check_tls(&plan, &cfg).unwrap();
        assert!(!plan.accept_insecure);
        assert_eq!(
            Activation::Explicit.check_tls(&plan, &cfg).unwrap_err(),
            TLS
        );
        plan.accept_insecure = true;
        Activation::Explicit.check_tls(&plan, &cfg).unwrap();
    }

    #[test]
    fn policy_defaults_do_not_change_windows() {
        let p = Plan::default();
        assert!(!p.tun && !p.system_proxy && !p.accept_insecure);
        assert!(unsafe_tls(
            &json!({"outbounds":[{"tls":{"insecure":true}}]})
        ));
        assert!(!unsafe_tls(
            &json!({"outbounds":[{"tls":{"insecure":false}}]})
        ));
    }

    #[test]
    #[ignore = "verify local migration in memory, without changing the live plan or network"]
    fn local_explicit_routes_check() -> Result<(), String> {
        let dir = PathBuf::from(
            std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing fixture directory")?,
        );
        let (snapshot, plan) = storage::load(&dir)?;
        let mut previous = plan.clone();
        previous.base_rules = None;
        let before = compile(&snapshot, &previous)?;
        let after = compile(&snapshot, &plan)?;
        assert!(
            before == after,
            "effective configuration changed on migration"
        );
        let exe = storage::exe(&dir);
        runtime::check(&exe, &after)?;
        if plan.tun {
            assert!(regex::Regex::new(MANAGED_CORE)
                .unwrap()
                .is_match(&exe.to_string_lossy()));
            let rules = after["route"]["rules"].as_array().unwrap();
            let idx = rules
                .iter()
                .position(|r| r == &udp_reentry_guard())
                .unwrap();
            assert!(rules[..idx].iter().all(
                |r| r["action"] == "hijack-dns" || r["inbound"] == json!(["wininet", "normal"])
            ));
        }
        let rows = plan.base_rules.as_ref().unwrap();
        println!(
            "base={} apps={} priority={} archive={}",
            rows.len(),
            plan.apps.len(),
            plan.domains.len(),
            snapshot.catalog["ruleCount"]
        );
        for target in ["normal", "isp", "direct", "block"] {
            let count = rows.iter().filter(|r| r.target == target).count()
                + plan.domains.iter().filter(|r| r.target == target).count()
                + plan.apps.iter().filter(|r| r.target == target).count();
            println!("{target} {count}");
        }
        let mut edited = plan.clone();
        for row in edited.base_rules.as_mut().unwrap() {
            if row.kind == "keyword" && row.value.starts_with("*.") {
                continue;
            }
            if matches!(
                row.kind.as_str(),
                "set" | "full" | "suffix" | "keyword" | "ip"
            ) {
                row.target = if row.target == "direct" {
                    "normal".into()
                } else {
                    "direct".into()
                };
            }
        }
        let candidate = compile(&snapshot, &edited)?;
        assert!(candidate != after);
        runtime::check(&exe, &candidate)?;
        Ok(())
    }

    #[test]
    #[ignore = "requires an imported sing-box directory, reads only, no listeners"]
    fn local_route_modes_check() -> Result<(), String> {
        let dir = PathBuf::from(
            std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing fixture directory")?,
        );
        let (snapshot, mut plan) = storage::load(&dir)?;
        let exe = storage::exe(&dir);
        plan.domains = vec![
            ("suffix", "https://sample.example.com/test?private=x", "isp"),
            ("full", "api.example.org", "normal"),
            ("keyword", "example-test", "block"),
            ("ip", "192.0.2.1", "direct"),
            ("regex", r"^docs[0-9]+\.example\.com$", "isp"),
        ]
        .into_iter()
        .map(|(kind, suffix, target)| super::super::DomainRule {
            kind: kind.into(),
            suffix: suffix.into(),
            target: target.into(),
            enabled: true,
        })
        .collect();
        system::normalize(&mut plan)?;
        assert_eq!(plan.domains[0].suffix, "sample.example.com");
        // Exercise modes with a fresh, empty policy.
        plan.routing = Some(Default::default());
        for mode in ["rule", "global", "direct"] {
            for tun in [false, true] {
                plan.route_mode = mode.into();
                plan.tun = tun;
                let mut cfg = compile(&snapshot, &plan)?;
                fallback::check(&exe, &cfg, &plan)?;
                if tun {
                    super::tun::use_gvisor(&mut cfg)?;
                    fallback::check(&exe, &cfg, &plan)?;
                }
                println!("OK {mode} tun={tun}");
            }
        }
        Ok(())
    }

    // Explicitly opt in to a fresh folder, a local migration source, and two HTTPS probes.
    // Never use the production directory, Windows proxy or TUN in this test.
    #[test]
    #[ignore = "requires an empty staging directory, local profiles and live proxy access"]
    fn staged_live_import() -> Result<(), String> {
        let Some(path) = std::env::var_os("NETDOCK_STAGING_DIR") else {
            return Ok(());
        };
        let dir = PathBuf::from(path);
        let (source, plan) = if dir.exists() {
            storage::load(&dir)?
        } else {
            fs::create_dir(&dir).map_err(|_| "Use a new, empty staging directory")?;
            let source = storage::prepare(&system::source().ok_or(NO_SOURCE)?, &dir)?;
            let plan = storage::initial(&source)?;
            storage::commit(&dir, &source, &plan)?;
            (source, plan)
        };
        assert!(!plan.tun && !plan.system_proxy);
        if system::busy(&plan, None) {
            return Err("端口冲突".into());
        }
        let (loaded, read_plan) = storage::load(&dir)?;
        assert!(read_plan == plan && loaded.catalog == source.catalog);
        let exe = storage::exe(&dir);
        let config = compile(&loaded, &plan)?;
        runtime::check(&exe, &config)?;
        println!("ordinary config OK");
        let tun = compile(
            &loaded,
            &Plan {
                tun: true,
                ..plan.clone()
            },
        )?;
        runtime::check(&exe, &tun)?;
        println!("TUN config OK");
        let mut running = runtime::start(&exe, &config, false, [plan.port, plan.isp_port])?;
        let outcome = probe(&plan, loaded.landing_ip(&config));
        println!("{outcome}");
        if std::env::var_os("NETDOCK_COMPARE_EGRESS").is_some() {
            use crate::singbox::system::egress;
            let (original, normal, isp) = thread::scope(|s| {
                let orig = s.spawn(|| egress(10809));
                let plain = s.spawn(|| egress(plan.port));
                let isp = egress(plan.isp_port);
                (orig.join().unwrap(), plain.join().unwrap(), isp)
            });
            println!(
                "observed original/normal/ISP: {} {} {} ; same fixed exit: {}, distinct routes: {}",
                original.is_some(),
                normal.is_some(),
                isp.is_some(),
                isp.is_some() && isp == original,
                normal.is_some() && isp.is_some() && normal != isp
            );
        }
        running.stop()?;
        assert!(!running.alive());
        assert!(!system::busy(&plan, None));
        assert_eq!(outcome.matches("HTTPS 可达").count(), 2);
        Ok(())
    }

    #[test]
    #[ignore = "requires live subscriptions; only refresh an in-memory copy"]
    fn staged_live_refresh() -> Result<(), String> {
        let Some(path) = std::env::var_os("NETDOCK_STAGING_DIR") else {
            return Ok(());
        };
        let dir = PathBuf::from(path);
        let (mut profile, plan) = storage::load(&dir)?;
        println!("{}", super::super::subscriptions::refresh(&mut profile)?);
        let cfg = compile(&profile, &plan)?;
        runtime::check(&storage::exe(&dir), &cfg)?;
        println!(
            "refreshed {} nodes, {} ISP paths",
            profile.catalog["nodes"].as_array().unwrap().len(),
            profile.catalog["isp"].as_array().unwrap().len()
        );
        Ok(())
    }
}
