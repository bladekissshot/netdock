use super::{
    import::{self, Snapshot},
    runtime, startup, storage, subscriptions, system, Plan,
};
use crate::{bindings, oc, BindingAccess};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{atomic::Ordering, Mutex},
    thread,
    time::Duration,
};
use tauri::{AppHandle, Manager};

const BUSY: &str = "sing-box 正在执行其他操作，请稍后重试";
const OFF: &str = "请先停止托管代理再更新配置文件";
const DEV: &str = "请使用打包后的 Windows 桌面应用";
const NO_SOURCE: &str = "请先导入本机配置，或重新加载有效的 profile.json 和 plan.json";
const DIR: &str = "无法访问 sing-box 本地配置目录";

#[derive(Default)]
pub struct Controller(Mutex<State>);
struct Active {
    id: uuid::Uuid,
    sample: startup::Sample,
    running: runtime::Running,
    plan: Plan,
    config: Value,
}
#[derive(Default)]
struct State {
    initialized: bool,
    preference: startup::Preference,
    starting: bool,
    startup_error: bool,
    source: Option<Snapshot>,
    plan: Plan,
    active: Option<Active>,
    needs_restart: bool,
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
    bindings::check_local_file(&path)?;
    Ok(Some(path.to_str().ok_or("不支持该程序路径")?.into()))
}

fn compile(source: &Snapshot, plan: &Plan) -> Result<Value, String> {
    let mut cfg = import::compile(source, plan)?;
    if plan.codex_isp {
        if !plan.tun {
            return Err("Codex 专用策略需要应用 TUN".into());
        }
        install_codex_rules(&mut cfg, &crate::codex::company_host()?)?;
    }
    if plan.tun {
        if plan.apps.is_empty() && !plan.codex_isp {
            return Err("应用 TUN 至少需要一条进程规则".into());
        }
        let exclude = system::exclusions()?;
        cfg["route"]["auto_detect_interface"] = json!(true);
        cfg["inbounds"]
            .as_array_mut()
            .ok_or(NO_SOURCE)?
            .push(json!({
                "type":"tun","tag":"app-tun","interface_name":"NetDock-TUN",
                "address":["172.30.254.1/30","fdfe:dcba:9876::1/126"],
                "auto_route":true,"strict_route":false,"stack":"mixed",
                "route_exclude_address":exclude
            }));
    }
    Ok(cfg)
}
// Scope the priority rules to the desktop and its Rust helper. Both explicit
// HTTP proxy connections and native TUN connections must take the same path.
fn install_codex_rules(cfg: &mut Value, company: &str) -> Result<(), String> {
    let app = json!([r"(?i)(^|\\)(codex|chatgpt|codex-app-server)\.exe$"]);
    let mut priority = vec![
        json!({"process_path_regex":app,"network":"udp","port":443,"action":"reject"}),
        json!({"process_path_regex":app,"ip_is_private":true,"outbound":"direct"}),
    ];
    if !company.is_empty() {
        cfg["dns"]["servers"]
            .as_array_mut()
            .ok_or(NO_SOURCE)?
            .push(json!({"type":"local","tag":"codex-office-dns"}));
        cfg["dns"]["rules"]
            .as_array_mut()
            .ok_or(NO_SOURCE)?
            .insert(0, json!({"domain":[company],"server":"codex-office-dns"}));
        cfg["outbounds"].as_array_mut().ok_or(NO_SOURCE)?.push(json!({"type":"direct","tag":"codex-office","domain_resolver":{"server":"codex-office-dns"}}));
        priority.push(json!({"domain":[company],"outbound":"codex-office"}));
    }
    priority.push(json!({"process_path_regex":app,"outbound":"isp"}));
    // The desktop's native, account-free test socket must also traverse the
    // ISP. Do not change the Windows browser or other applications' routes.
    priority.push(json!({"inbound":["app-tun"],"process_path_regex":[r"(?i)(^|\\)netdock\.exe$"],"network":"tcp","port":443,"outbound":"isp"}));
    priority.push(json!({"inbound":["app-tun"],"ip_cidr":["172.30.254.2/32","fdfe:dcba:9876::2/128"],"port":53,"action":"hijack-dns"}));
    cfg["route"]["find_process"] = json!(true);
    cfg["route"]["rules"]
        .as_array_mut()
        .ok_or(NO_SOURCE)?
        .splice(0..0, priority);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodexRoute {
    id: uuid::Uuid,
    pub port: u16,
    pub ip: std::net::IpAddr,
    pub protected: bool,
}
impl CodexRoute {
    pub fn verify(self) -> Result<(), String> {
        match system::trace(self.port) {
            Some((addr, true)) if addr == self.ip => Ok(()),
            Some(_) => Err("出口不符合预期的日本静态 IP，未放行登录".into()),
            None => Err("未能从 ISP 入口确认出口地址和日本地区，请检查代理链".into()),
        }
    }
}
fn route(active: &mut Active) -> Option<CodexRoute> {
    if !active.running.alive() {
        return None;
    }
    let mut socks = active.config["outbounds"]
        .as_array()?
        .iter()
        .filter(|v| v["type"] == "socks");
    let ip = socks.next()?["server"]
        .as_str()?
        .parse::<std::net::IpAddr>()
        .ok()?;
    if !socks.all(|n| n["server"].as_str().and_then(|v| v.parse().ok()) == Some(ip)) {
        return None;
    }
    Some(CodexRoute {
        id: active.id,
        port: active.plan.isp_port,
        ip,
        protected: active.plan.codex_isp && active.plan.tun && runtime::adapter() == Some(true),
    })
}
pub(crate) fn codex_route(app: &AppHandle) -> Option<CodexRoute> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.try_lock().ok()?;
    route(state.active.as_mut()?)
}
pub(crate) fn prepare_codex(app: &AppHandle) -> Result<CodexRoute, String> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.try_lock().map_err(|_| BUSY)?;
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
        .filter(|r| r.protected)
    {
        return Ok(current);
    }
    let mut plan = state.plan.clone();
    plan.tun = true;
    plan.codex_isp = true;
    plan.apps.retain(|a| {
        !matches!(
            Path::new(&a.path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "codex.exe" | "chatgpt.exe" | "codex-app-server.exe"
        )
    });
    for name in ["codex.exe", "ChatGPT.exe"] {
        plan.apps.insert(
            0,
            super::AppRule {
                path: name.into(),
                target: "isp".into(),
            },
        );
    }
    let cfg = compile(state.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
    runtime::check(&storage::exe(&dir), &cfg)?;
    if crate::codex::cancelled(app) {
        return Err("操作已取消".into());
    }
    state.activate(&dir, plan, &cfg, app)?;
    state
        .active
        .as_mut()
        .and_then(route)
        .filter(|r| r.protected)
        .ok_or("无法确认 Codex 专用 TUN 和 ISP 入口".into())
}
fn unsafe_tls(config: &Value) -> bool {
    config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|o| o["tls"]["insecure"] == true)
}
fn probe(plan: &Plan, config: &Value) -> String {
    let (normal, fixed) = thread::scope(|s| {
        let first = s.spawn(|| system::probe(plan.port));
        let mut fixed = system::probe(plan.isp_port);
        // The first dial may precede urltest's first successful chain selection.
        if plan.isp.is_empty() && fixed == "未收到 HTTPS 204" {
            thread::sleep(Duration::from_secs(2));
            fixed = system::probe(plan.isp_port);
        }
        (first.join().unwrap_or_else(|_| "测试失败".into()), fixed)
    });
    let (a, b) = thread::scope(|s| {
        let first = s.spawn(|| system::egress(plan.port));
        let other = system::egress(plan.isp_port);
        (first.join().unwrap_or(None), other)
    });
    let expected = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|o| o["type"] == "socks")
        .and_then(|o| o["server"].as_str()?.parse::<std::net::IpAddr>().ok());
    let route = match (a, b) {
        (Some(x), Some(y)) if x == y => "两入口观测到相同出口，请检查规则",
        (Some(_), Some(_)) => "两入口出口不同",
        _ => "未能对比两个出口",
    };
    let landing = match (b, expected) {
        (Some(x), Some(y)) if x == y => "ISP 公网 IP 与落地地址一致",
        (Some(_), Some(_)) => "ISP 公网 IP 与落地地址不同，请核对供应商出口",
        _ => "未确认 ISP 公网 IP",
    };
    format!("常规入口 {normal} · ISP 入口 {fixed}。{route}。{landing}。")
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
    fn view(&self, notice: String) -> Value {
        let active = self.active.as_ref().map(|a| &a.plan);
        json!({"catalog":self.source.as_ref().map(|s|&s.catalog),"plan":self.plan,"active":active,
          "autoConnect":self.preference.auto_connect,"starting":self.starting,
          "startupError":self.startup_error,"google":self.active.as_ref().and_then(|a|a.sample.get()),
          "running":active.is_some(),"needsRestart":active.is_some() && self.needs_restart,"notice":if notice.is_empty(){&self.notice}else{&notice},
          "version":if self.source.is_some(){"1.13.14"}else{""},
          "readOnly":tauri::is_dev(),"portsBusy":system::busy(&self.plan,active),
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
            self.notice = "Windows 代理已被外部更改，当前不再标记为已接管。".into();
        }
    }
    fn stop(&mut self, dir: &Path) -> Result<(), String> {
        let clean = system::restore(dir)?;
        if let Some(active) = &mut self.active {
            active.running.stop()?;
        }
        self.active = None;
        self.startup_error = false;
        self.notice = if !clean {
            "Windows 代理已在外部修改，已保留外部设置".into()
        } else {
            String::new()
        };
        Ok(())
    }
    fn launch(&mut self, dir: &Path, plan: Plan, config: &Value) -> Result<(), String> {
        let mut running = runtime::start(
            &storage::exe(dir),
            config,
            plan.tun,
            [plan.port, plan.isp_port],
        )?;
        if plan.system_proxy || plan.clear_proxy {
            if let Err(err) = system::apply(dir, &plan) {
                let _ = running.stop();
                return Err(err);
            }
        }
        self.active = Some(Active {
            id: uuid::Uuid::new_v4(),
            sample: startup::begin(plan.port),
            running,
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
    ) -> Result<(), String> {
        if unsafe_tls(cfg) && !plan.accept_insecure {
            return Err("所选线路包含跳过 TLS 证书验证的节点，请先在接入设置确认或换线".into());
        }
        if plan.system_proxy || plan.clear_proxy {
            system::preflight()?;
        }
        let previous = self
            .active
            .as_ref()
            .map(|a| (a.plan.clone(), a.config.clone()));
        if system::busy(&plan, previous.as_ref().map(|p| &p.0)) {
            return Err("端口被外部进程占用，请修改入口端口".into());
        }
        if exiting(app) {
            return Err(BUSY.into());
        }
        self.stop(dir)?;
        let result = self.launch(dir, plan.clone(), cfg).and_then(|_| {
            if exiting(app) {
                return Err(BUSY.into());
            }
            storage::save(&dir.join(storage::PLAN), &plan)
        });
        if let Err(e) = result {
            self.stop(dir)?;
            if let Some((old, old_cfg)) = previous.filter(|(old, _)| !exiting(app) && !old.tun) {
                let restored = self.launch(dir, old, &old_cfg).is_ok();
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
        self.plan = plan;
        self.needs_restart = false;
        Ok(())
    }

    fn connect_on_open(&mut self, app: &AppHandle, dir: &Path) -> Result<(), String> {
        if !self.starting || self.active.is_some() || exiting(app) {
            return Ok(());
        }
        self.starting = false;
        let Some(plan) = self.preference.plan(&self.plan) else {
            return Ok(());
        };
        if crate::codex::busy(app) {
            return Err("Codex 正在切换，未自动更改代理".into());
        }
        let cfg = compile(self.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
        runtime::check(&storage::exe(dir), &cfg)?;
        self.activate(dir, plan, &cfg, app)?;
        self.notice.clear();
        Ok(())
    }
}

pub fn handle(
    app: &AppHandle,
    action: &str,
    plan: Option<Plan>,
    group: Option<Value>,
) -> Result<Value, String> {
    let controller = app.state::<Controller>();
    let mut state = if matches!(action, "view" | "status" | "summary") {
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
    if action == "summary" {
        return Ok(
            json!({"running":state.active.is_some(),"starting":state.starting,
            "startupError":state.startup_error,"google":state.active.as_ref().and_then(|a|a.sample.get())}),
        );
    }
    if !matches!(action, "view" | "status" | "folder" | "subscriptions") && crate::codex::busy(app)
    {
        return Err("Codex 正在检查或切换网络，请稍后操作".into());
    }
    let dir = root(app)?;
    state.init(&dir);
    state.reconcile(&dir);
    if state.starting && !matches!(action, "view" | "status" | "disableStartup") {
        return Err("sing-box 正在自动连接，请稍后再操作".into());
    }
    if state.active.as_ref().is_some_and(|a| a.plan.codex_isp)
        && matches!(action, "stop" | "start")
        && !crate::codex::in_company_mode()
    {
        return Err("请先切回公司 API，避免在订阅会话运行时重启或停止代理".into());
    }
    let mut notice = String::new();
    match action {
        "view" | "status" => {}
        "enableStartup" | "disableStartup" => {
            let enable = action == "enableStartup";
            if enable && state.source.is_none() {
                return Err(NO_SOURCE.into());
            }
            state.preference.save(&dir, enable)?;
            if !enable {
                state.starting = false
            }
            notice = if enable {
                "已开启自动连接，下次打开 NetDock 时使用最后保存的节点和规则分流。"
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
            let win = std::env::var_os("SystemRoot").ok_or(DIR)?;
            Command::new(PathBuf::from(win).join("explorer.exe"))
                .arg(&dir)
                .spawn()
                .map_err(|_| DIR)?;
        }
        "import" | "choose" | "reload" if state.active.is_some() => return Err(OFF.into()),
        "import" | "choose" => {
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
            let source = storage::prepare(&origin, &dir)?;
            let defaults = storage::initial(&source)?;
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
                    let cfg = import::compile(&source, &saved)?;
                    runtime::check(&storage::exe(&dir), &cfg)?;
                    saved.accept_insecure = false;
                    storage::commit(&dir, &source, &saved)?;
                    state.source = Some(source);
                    state.plan = saved;
                    state.needs_restart = state.active.is_some();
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
        "check" | "save" | "start" => {
            let mut plan = plan.ok_or("缺少代理方案")?;
            system::normalize(&mut plan)?;
            let cfg = compile(state.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
            runtime::check(&storage::exe(&dir), &cfg)?;
            match action {
                "save" => {
                    storage::save(&dir.join(storage::PLAN), &plan)?;
                    state.plan = plan;
                }
                "start" => {
                    state.activate(&dir, plan, &cfg, app)?;
                    state.notice.clear();
                }
                _ => notice = "内核配置检查通过。尚未测试远端连接或 TUN 驱动。".into(),
            }
        }
        "test" => {
            let active = state.active.as_mut().ok_or("请先启动托管代理")?;
            active.sample = startup::begin(active.plan.port);
            notice = probe(&active.plan, &active.config);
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
    let mut wait_for_oc = false;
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
                    wait_for_oc = state.plan.tun;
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
        // OC's initial launch checks for existing VPN adapters. Let its first
        // preflight finish before an optional TUN can be visible to that check.
        if wait_for_oc {
            for _ in 0..100 {
                if exiting(&app) {
                    return;
                }
                let status = oc::report(&app.state::<oc::Controller>(), false);
                if status
                    .is_ok_and(|r| !matches!(r.phase, oc::Phase::Checking | oc::Phase::Starting))
                {
                    break;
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
        loop {
            thread::sleep(Duration::from_secs(2));
            if let Ok(mut state) = c.0.try_lock() {
                state.reconcile(&dir);
            };
        }
    });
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "local saved node and real Google probe on isolated ports, no Windows proxy or TUN changes"]
    fn startup_google_isolated() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (source, saved) = storage::load(&dir)?;
        let settings = startup::Preference { auto_connect: true };
        let mut plan = settings.plan(&saved).unwrap();
        assert!(plan.system_proxy && !plan.clear_proxy && plan.route_mode == "rule");
        assert!(plan.node == saved.node && plan.isp == saved.isp);
        // Leave the desktop's current two listeners and WinINet configuration alone.
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        plan.port = a.local_addr().unwrap().port();
        plan.isp_port = b.local_addr().unwrap().port();
        plan.tun = false;
        plan.codex_isp = false;
        plan.system_proxy = false;
        let cfg = compile(&source, &plan)?;
        if unsafe_tls(&cfg) && !plan.accept_insecure {
            return Err("unconfirmed TLS policy".into());
        }
        let exe = storage::exe(&dir);
        runtime::check(&exe, &cfg)?;
        drop((a, b));
        let mut state = State::default();
        state.launch(&dir, plan, &cfg)?;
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
    fn codex_priority_wins_over_normal_direct_and_isp_domains() {
        let mut cfg = json!({"dns":{"servers":[],"rules":[]},"outbounds":[],
            "route":{"rules":[{"inbound":["normal"],"outbound":"direct"}]}});
        install_codex_rules(&mut cfg, "work.example.invalid").unwrap();
        let rules = &cfg["route"]["rules"];
        assert_eq!(rules[0]["action"], "reject");
        assert_eq!(rules[1]["ip_is_private"], true);
        assert_eq!(rules[2]["outbound"], "codex-office");
        assert_eq!(rules[3]["outbound"], "isp");
        assert_eq!(rules[6]["outbound"], "direct");
        let re = regex::Regex::new(rules[3]["process_path_regex"][0].as_str().unwrap()).unwrap();
        assert!(re.is_match(r"C:\Program Files\WindowsApps\app\ChatGPT.exe"));
        assert!(re.is_match(r"C:\tools\CoDeX.exe"));
        assert!(!re.is_match(r"C:\tools\othercodex.exe"));
        assert_eq!(cfg["dns"]["rules"][0]["server"], "codex-office-dns");
    }

    #[test]
    #[ignore = "current local configuration; isolated loopback ports only, test process replaces the target matcher"]
    fn local_codex_proxy_check() -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (source, mut plan) = storage::load(&dir)?;
        plan.codex_isp = true;
        plan.tun = true;
        let exe = storage::exe(&dir);
        for mode in ["rule", "global", "direct"] {
            plan.route_mode = mode.into();
            runtime::check(&exe, &compile(&source, &plan)?)?;
        }
        // No system changes, no real client or sign-in. Exercise the exact priority
        // policy with a test HTTPS client, even in global direct mode.
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        plan.port = a.local_addr().unwrap().port();
        plan.isp_port = b.local_addr().unwrap().port();
        plan.tun = false;
        let mut cfg = import::compile(&source, &plan)?;
        install_codex_rules(&mut cfg, "test.invalid")?;
        for r in cfg["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .take(4)
        {
            if r.get("process_path_regex").is_some() {
                r["process_path_regex"] = json!([r"(?i)(^|\\)curl\.exe$"]);
            }
        }
        runtime::check(&exe, &cfg)?;
        drop((a, b));
        let mut active = Active {
            id: uuid::Uuid::new_v4(),
            sample: Default::default(),
            running: runtime::start(&exe, &cfg, false, [plan.port, plan.isp_port])?,
            plan,
            config: cfg,
        };
        thread::sleep(Duration::from_secs(4));
        let fixed = route(&mut active).ok_or("no ISP reference")?;
        let ordinary = CodexRoute {
            port: active.plan.port,
            ..fixed
        };
        let fixed_ok = fixed.verify().is_ok() || fixed.verify().is_ok();
        let ordinary_ok = ordinary.verify().is_ok();
        active.running.stop()?;
        assert!(
            fixed_ok && ordinary_ok,
            "JP checks: dedicated={fixed_ok}, priority={ordinary_ok}"
        );
        Ok(())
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
        for mode in ["rule", "global", "direct"] {
            for tun in [false, true] {
                plan.route_mode = mode.into();
                plan.tun = tun;
                let cfg = compile(&snapshot, &plan)?;
                runtime::check(&exe, &cfg)?;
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
        let outcome = probe(&plan, &config);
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
