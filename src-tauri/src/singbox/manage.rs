use super::{
    fallback,
    import::{self, Snapshot},
    office, runtime, startup, steam, storage, subscriptions, system, Plan,
};
use crate::{bindings, oc, BindingAccess};
use import::pool::{isp_selector, unsafe_tls, Pool, ISP_CHAIN};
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

const TLS: &str = "所选线路包含跳过 TLS 证书验证的节点，请先在接入设置确认或换线";
const BUSY: &str = "sing-box 正在执行其他操作，请稍后重试";
const OFF: &str = "请先停止托管代理再更新配置文件";
const DEV: &str = "请使用打包后的桌面应用";
const NO_SOURCE: &str = "请先导入本机配置，或重新加载有效的 profile.json 和 plan.json";
const DIR: &str = "无法访问 sing-box 本地配置目录";

enum Activation {
    #[cfg(windows)]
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
    pub(crate) fn isp_bypassed(&self, app: &AppHandle) -> Result<bool, String> {
        let mut state = self.0.try_lock().map_err(|_| BUSY)?;
        state.init(&root(app)?);
        Ok(state.plan.isp_bypass)
    }
}
struct Active {
    // Pin the expected exit to the running core, even across pending edits and rollback.
    landing_ip: Option<std::net::IpAddr>,
    #[cfg(windows)]
    id: uuid::Uuid,
    sample: startup::Sample,
    #[cfg(target_os = "macos")]
    dns: Option<super::mac_dns::Guard>,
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
    #[cfg(target_os = "macos")]
    resume_at: Option<std::time::Instant>,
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
    let company = if plan.codex_isp || plan.codex_api {
        #[cfg(target_os = "macos")]
        return Err("请先解除 Windows 版 Codex 专用策略".into());
        #[cfg(windows)]
        {
            if !plan.tun || plan.codex_isp == plan.codex_api {
                return Err("Codex 专用策略需要应用 TUN".into());
            }
            let company = crate::codex::company_host()?;
            install_codex_rules(&mut cfg, &company, plan.codex_isp)?;
            provider_selector(&mut cfg, &mut sets, plan.codex_isp)?;
            company
        }
    } else {
        let rules = web_rules(&mut cfg)?;
        cfg["route"]["rules"]
            .as_array_mut()
            .ok_or(NO_SOURCE)?
            .splice(0..0, rules);
        String::new()
    };
    // User-pinned sites have the same priority as account sites, including
    // when a different mode is selected for the explicit normal listener.
    sets.add(
        import::live::OFFICE,
        vec![office::candidates(plan, &source.oc_domains, &company)],
    );
    sets.install(&mut cfg, plan)?;
    for section in ["route", "dns"] {
        let rules = cfg[section]["rules"].as_array_mut().ok_or(NO_SOURCE)?;
        for i in (0..rules.len()).rev() {
            if rules[i]["domain_suffix"] == json!(ISP_WEB_DOMAINS) {
                let mut pinned = rules[i].clone();
                pinned.as_object_mut().unwrap().remove("domain_suffix");
                pinned["rule_set"] = json!([import::live::PINNED]);
                rules.insert(i + 1, pinned);
            }
        }
    }
    let vpn = system::vpn_routes(plan.tun)?;
    if plan.tun {
        if plan.apps.is_empty() && !plan.codex_isp && !plan.codex_api {
            return Err("应用 TUN 至少需要一条进程规则".into());
        }
        restrict_tun(&mut cfg, &[], import::BROWSERS)?;
        #[cfg(windows)]
        if plan.system_proxy {
            cfg["inbounds"].as_array_mut().ok_or(NO_SOURCE)?.push(json!({
                "type":"mixed","tag":"wininet","listen":system::MANAGED_IP,"listen_port":plan.port
            }));
        }
        cfg["route"]["auto_detect_interface"] = json!(true);
        let mut tun = json!({
            "type":"tun","tag":"app-tun",
            "address":["172.30.254.1/30","fdfe:dcba:9876::1/126"],
            "auto_route":true,"strict_route":false,"stack":"mixed",
            "route_exclude_address":vpn.exclude
        });
        #[cfg(target_os = "macos")]
        {
            tun["address"][0] = json!(format!("{}/30", system::TUN_ADDR));
        }
        if cfg!(windows) {
            tun["interface_name"] = json!("NetDock-TUN");
        }
        cfg["inbounds"].as_array_mut().ok_or(NO_SOURCE)?.push(tun);
    }
    steam::install(&mut cfg, plan)?;
    office::install(&mut cfg, plan, &vpn, &source.oc_domains, &company)?;
    #[cfg(target_os = "macos")]
    if plan.tun {
        super::mac_dns::configure(&mut cfg, &vpn)?;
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

fn udp_reentry_guard() -> Value {
    json!({
        "inbound":["app-tun"], "network":"udp",
        "process_path_regex":[MANAGED_CORE],
        "action":"reject", "method":"drop"
    })
}

fn restrict_tun(cfg: &mut Value, apps: &[super::AppRule], browsers: &str) -> Result<(), String> {
    let has_live_apps = cfg["route"]["rule_set"]
        .as_array()
        .is_some_and(|sets| sets.iter().any(|s| s["tag"] == import::live::ALLOWED));
    let mut allowed = vec![browsers.to_owned()];
    for app in apps {
        if app.enabled && app.target != "direct" {
            allowed.push(import::pattern(&app.path)?);
        }
    }
    // Codex, its packaged runtime, and the NetDock probe already have
    // narrowly scoped priority rules. Stop all other unidentified/unlisted
    // sockets before HTTP/TLS/QUIC sniffing, UDP rejects or domain routing.
    let rules = cfg["route"]["rules"].as_array_mut().ok_or(NO_SOURCE)?;
    // Preserve the TUN gateway DNS handler. All DIRECT shortcuts, including
    // the default allowlist miss, must come after the re-entry guard.
    let dns = rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .ok_or(NO_SOURCE)?;
    rules.insert(dns + 1, udp_reentry_guard());
    let web = rules
        .iter()
        .position(|r| r["action"] == "sniff")
        .ok_or(NO_SOURCE)?;
    rules.insert(
        web,
        json!({"type":"logical","mode":"and","rules":[
        {"inbound":["app-tun","wininet"]},{"process_path_regex":allowed,"invert":true}
    ],"outbound":"direct"}),
    );
    if has_live_apps {
        rules[web]["rules"]
            .as_array_mut()
            .ok_or(NO_SOURCE)?
            .push(json!({"rule_set":[import::live::ALLOWED],"invert":true}));
    }
    cfg["route"]["find_process"] = json!(true);

    // Windows DNS Client often owns the socket instead of the caller.
    // Use a non-proxied resolver for shared lookups after the narrowly
    // scoped office / account rules. Never send the TUN resolver to itself.
    let direct = import::direct_resolver(cfg)
        .and_then(|s| s["tag"].as_str())
        .ok_or(NO_SOURCE)?
        .to_owned();
    let dns = cfg["dns"]["rules"].as_array_mut().ok_or(NO_SOURCE)?;
    let web_dns = dns
        .iter()
        .position(|r| r["server"] == "codex-isp-dns")
        .ok_or(NO_SOURCE)?;
    dns.insert(web_dns + 1, json!({"inbound":["app-tun"],"server":direct}));
    Ok(())
}
// Match the package root, including the independently versioned PrimaryRuntime.
// Names like node.exe and pwsh.exe alone would redirect unrelated system tools.
#[cfg(windows)]
const CODEX_EXE: &str = r"(?i)(^|\\)(codex|chatgpt|codex-app-server)\.exe$";
// The installed Skydive binary also matches CODEX_PACKAGE. Only subscription
// mode adds the shell alias, resource path and bare-name fallback. Do not
// persist these as general application rules when changing providers.
#[cfg(windows)]
const SKYDIVE_SUBSCRIPTION: &str = r"(?i)(^skydive\.exe$|[\\/]resources[\\/]skydive[\\/]skydive\.exe$|(^|[\\/])openai-skydive-taskbar\.exe$)";
#[cfg(windows)]
const CODEX_PACKAGE: &str = r"(?i)\\WindowsApps\\OpenAI\.Codex(_[^\\]+__2p2nqsd0c76g0|PrimaryRuntime\.v[^\\]+__3k8sg7r9htsxt)\\.+\.exe$";
use super::web::ISP_WEB_DOMAINS;
fn web_rules(cfg: &mut Value) -> Result<Vec<Value>, String> {
    #[cfg(windows)]
    let peer = "172.30.254.2/32";
    #[cfg(target_os = "macos")]
    let peer = format!("{}/32", system::TUN_PEER);
    let mut priority = vec![
        json!({"inbound":["app-tun"],"ip_cidr":[peer,"fdfe:dcba:9876::2/128"],"port":53,"action":"hijack-dns"}),
    ];
    // Only selected processes and known browsers reach this TUN sniffer.
    // Explicit CONNECT requests already carry the hostname.
    priority.push(json!({"type":"logical","mode":"and","rules":[
        {"inbound":["app-tun"],"port":[80,443]},
        {"ip_is_private":true,"invert":true}
    ],"action":"sniff","sniffer":["http","tls","quic"],"timeout":"500ms"}));
    priority.extend(super::web::pinned(cfg)?);
    Ok(priority)
}

// Keep the account-site and fixed-inlet policies independent of the
// desktop provider. Its selector is changed only in the verified switch
// transaction after the desktop has closed.
#[cfg(windows)]
fn provider_selector(
    cfg: &mut Value,
    sets: &mut import::live::Sets,
    subscription: bool,
) -> Result<(), String> {
    let selected = if subscription { "isp" } else { "proxy" };
    cfg["outbounds"]
        .as_array_mut()
        .ok_or(NO_SOURCE)?
        .push(json!({
            "type":"selector","tag":"nd-provider","outbounds":["isp","proxy"],
            "default":selected,"interrupt_exist_connections":true
        }));
    let mut apps = vec![CODEX_EXE, CODEX_PACKAGE];
    if subscription {
        apps.push(SKYDIVE_SUBSCRIPTION);
    }
    sets.add("nd-live-provider", vec![json!({"process_path_regex":apps})]);
    for r in cfg["route"]["rules"].as_array_mut().ok_or(NO_SOURCE)? {
        let desktop = r["process_path_regex"][0] == CODEX_EXE;
        if desktop {
            r.as_object_mut()
                .ok_or(NO_SOURCE)?
                .remove("process_path_regex");
            r["rule_set"] = json!(["nd-live-provider"]);
        }
        if (desktop || r["process_path_regex"][0] == PROBE_EXE) && r["outbound"] == selected {
            r["outbound"] = json!("nd-provider");
        }
    }
    Ok(())
}

#[cfg(windows)]
const PROBE_EXE: &str = r"(?i)(^|\\)netdock\.exe$";

#[cfg(windows)]
fn install_codex_rules(cfg: &mut Value, company: &str, subscription: bool) -> Result<(), String> {
    if !subscription && company.is_empty() {
        return Err("未找到公司 API 网关，未启用普通代理分流".into());
    }
    let outbound = if subscription { "isp" } else { "proxy" };
    let mut app = vec![CODEX_EXE, CODEX_PACKAGE];
    if subscription {
        app.push(SKYDIVE_SUBSCRIPTION);
    }
    let mut web = web_rules(cfg)?;
    let mut priority = vec![
        web.remove(0), // TUN DNS must precede all private-address exceptions.
        json!({"process_path_regex":app,"ip_is_private":true,"outbound":"direct"}),
        json!({"process_path_regex":app,"network":"udp","port":443,"action":"reject"}),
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
    priority.push(json!({"process_path_regex":app,"outbound":outbound}));
    // The desktop's native, account-free test socket follows the same route.
    priority.push(json!({"inbound":["app-tun"],"process_path_regex":[PROBE_EXE],"network":"tcp","port":443,"outbound":outbound}));
    priority.extend(web);
    // Shell clients use the fixed listener. Imported direct rules must not
    // divert their public HTTP requests before the original fixed rule.
    priority.push(json!({"inbound":["fixed"],"ip_is_private":true,"outbound":"direct"}));
    priority.push(json!({"inbound":["fixed"],"network":"udp","port":443,"action":"reject"}));
    priority.push(json!({"inbound":["fixed"],"outbound":"isp"}));
    cfg["route"]["find_process"] = json!(true);
    cfg["route"]["rules"]
        .as_array_mut()
        .ok_or(NO_SOURCE)?
        .splice(0..0, priority);
    Ok(())
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodexRoute {
    id: uuid::Uuid,
    pub port: u16,
    pub ip: std::net::IpAddr,
    pub protected: bool,
    pub isp_bypass: bool,
    pub api: bool,
    pub normal_port: u16,
}
#[cfg(windows)]
impl CodexRoute {
    pub fn verify(self) -> Result<(), String> {
        if self.isp_bypass {
            return Err("ISP 已熔断，当前使用 Proxy，无法核验日本静态 IP。".into());
        }
        match system::trace(self.port) {
            Some((addr, true)) if addr == self.ip => Ok(()),
            Some(_) => Err("出口不符合预期的日本静态 IP，未放行登录".into()),
            None => Err("未能从 ISP 入口确认出口地址和日本地区，请检查代理链".into()),
        }
    }
}
#[cfg(windows)]
fn route(active: &mut Active) -> Option<CodexRoute> {
    if !active.running.alive() {
        return None;
    }
    let ip = active.landing_ip?;
    let tun = active.plan.tun && runtime::tun_up();
    Some(CodexRoute {
        id: active.id,
        port: active.plan.isp_port,
        ip,
        protected: active.plan.codex_isp && tun && !active.plan.isp_bypass,
        isp_bypass: active.plan.isp_bypass,
        api: active.plan.codex_api && tun,
        normal_port: active.plan.port,
    })
}
#[cfg(windows)]
pub(crate) fn codex_route(app: &AppHandle) -> Option<CodexRoute> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.try_lock().ok()?;
    route(state.active.as_mut()?)
}
#[cfg(windows)]
fn set_codex_mode(plan: &mut Plan, subscription: bool) {
    plan.tun = true;
    plan.codex_isp = subscription;
    plan.codex_api = !subscription;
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
                enabled: true,
                path: name.into(),
                target: if subscription { "isp" } else { "normal" }.into(),
            },
        );
    }
}

#[cfg(windows)]
impl CodexRoute {
    pub fn matches_mode(self, subscription: bool) -> bool {
        if subscription {
            self.protected
        } else {
            self.api
        }
    }
    pub fn normal_reachable(self) -> bool {
        system::egress(self.normal_port).is_some()
    }
}

// The desktop is closed before the adapter changes. Never hold the state
// mutex during login, network checks or config edits. Codex's busy flag
// excludes other writers until the operation has committed or rolled back.
#[cfg(windows)]
pub(crate) fn with_codex_route<T>(
    app: &AppHandle,
    subscription: bool,
    work: impl FnOnce(CodexRoute) -> Result<T, String>,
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
        .filter(|r| r.matches_mode(subscription))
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
    set_codex_mode(&mut plan, subscription);
    let cfg = compile(state.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
    fallback::check(&storage::exe(&dir), &cfg, &plan)?;
    if crate::codex::cancelled(app) {
        return Err("操作已取消".into());
    }
    let hot = previous.as_ref().is_some_and(|(old, prior, _)| {
        let mut changed = old.clone();
        set_codex_mode(&mut changed, subscription);
        old.tun
            && (old.codex_api || old.codex_isp)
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
                .filter(|r| r.matches_mode(subscription))
                .ok_or_else(|| "无法确认 Codex 应用 TUN 和目标出口".to_owned())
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
    let (a, b) = thread::scope(|s| {
        let first = s.spawn(|| system::egress(plan.port));
        let other = system::egress(plan.isp_port);
        (first.join().unwrap_or(None), other)
    });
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
    format!("常规入口 {normal} · ISP 入口 {fixed}。{route}。{landing}。")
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
            #[cfg(windows)]
            {
                self.id = uuid::Uuid::new_v4();
            }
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
        #[cfg(windows)]
        let mut plan = plan;
        #[cfg(windows)]
        // Older builds kept ISP enabled when returning to the company API.
        if plan.codex_api || plan.codex_isp {
            set_codex_mode(&mut plan, !crate::codex::in_company_mode());
        }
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
            || plan.codex_isp != prev.codex_isp
            || plan.codex_api != prev.codex_api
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
          "ispSites":ISP_WEB_DOMAINS,"autoConnect":self.preference.auto_connect,"starting":self.starting,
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
            #[cfg(target_os = "macos")]
            if self.preference.auto_connect {
                self.resume_at = Some(std::time::Instant::now() + Duration::from_secs(5));
            }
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
    fn stop(&mut self, dir: &Path) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            self.resume_at = None;
        }
        self.stop_for(dir, None)
    }
    fn stop_for(&mut self, dir: &Path, next: Option<&Plan>) -> Result<(), String> {
        let clean =
            next.is_some_and(|plan| system::matches_plan(dir, plan)) || system::restore(dir)?;
        if let Some(active) = &mut self.active {
            #[cfg(target_os = "macos")]
            drop(active.dns.take());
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
        let mut running = runtime::start(
            &storage::exe(dir),
            &live,
            plan.tun,
            [plan.port, plan.isp_port],
        )?;
        #[cfg(target_os = "macos")]
        if plan.tun {
            let ready = || {
                (0..4).any(|attempt| {
                    if attempt > 0 {
                        thread::sleep(Duration::from_millis(250));
                    }
                    super::mac_dns::healthy()
                })
            };
            if !ready() {
                // Some Darwin networks cannot return mixed-stack TCP NAT.
                // Retry with userspace TCP once, before publishing system DNS.
                running.stop()?;
                live["inbounds"][2]["stack"] = json!("gvisor");
                running =
                    runtime::start(&storage::exe(dir), &live, true, [plan.port, plan.isp_port])?;
                if !ready() {
                    running.stop()?;
                    return Err("TUN 网关未通过 TCP 和 UDP 回环检查".into());
                }
            }
        }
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
            #[cfg(target_os = "macos")]
            dns: None,
            landing_ip,
            #[cfg(windows)]
            id: uuid::Uuid::new_v4(),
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
            let provider_switch = crate::codex::busy(app);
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
        #[cfg(target_os = "macos")]
        {
            self.resume_at = None;
        }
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
            "apps" => {
                plan.apps.clone_from(&edit.apps);
                #[cfg(windows)]
                if plan.codex_isp || plan.codex_api {
                    set_codex_mode(plan, plan.codex_isp);
                }
            }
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
                (true, true) => "ISP 已熔断，原走 ISP 的网站和应用已切到 Proxy。",
                (false, true) => "已取消熔断，恢复原 ISP 分流。",
                (true, false) => "已保存熔断设置，启动后原 ISP 流量将走 Proxy。",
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

    #[cfg(windows)]
    fn connect_on_open(&mut self, app: &AppHandle, dir: &Path) -> Result<(), String> {
        if !self.starting || self.active.is_some() || exiting(app) {
            return Ok(());
        }
        self.starting = false;
        let Some(plan) = self.preference.plan(&self.plan) else {
            return Ok(());
        };
        #[cfg(windows)]
        if crate::codex::busy(app) {
            return Err("Codex 正在切换，未自动更改代理".into());
        }
        let cfg = compile(self.source.as_ref().ok_or(NO_SOURCE)?, &plan)?;
        fallback::check(&storage::exe(dir), &cfg, &plan)?;
        self.activate(dir, plan, &cfg, app, Activation::AutoConnect)?;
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
    let mut state = if matches!(
        action,
        "view" | "status" | "summary" | "subscriptions" | "landingList" | "testLines"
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
    ) && crate::codex::busy(app)
    {
        return Err("Codex 正在检查或切换网络，请稍后操作".into());
    }
    let dir = root(app)?;
    state.init(&dir);
    state.reconcile(&dir);
    if state.starting && !matches!(action, "view" | "status" | "disableStartup") {
        return Err("sing-box 正在自动连接，请稍后再操作".into());
    }
    #[cfg(windows)]
    if state.active.as_ref().is_some_and(|a| a.plan.codex_isp)
        && action == "stop"
        && !crate::codex::in_company_mode()
    {
        return Err("请先切回公司 API，避免在订阅会话运行时重启或停止代理".into());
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
            if !enable {
                #[cfg(target_os = "macos")]
                {
                    state.resume_at = None;
                }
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
            {
                if action == "import" && source.template["splitProxy"] == true {
                    super::proxifier::read(&origin, &mut defaults)?;
                }
                system::normalize(&mut defaults)?;
            }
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
                    #[cfg(target_os = "macos")]
                    {
                        source.apply_pins(&dir)?;
                        import::refresh_catalog(&mut source)?;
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
            #[cfg(windows)]
            if action != "check"
                && state.plan.codex_api
                && (!plan.codex_api || !plan.tun || plan.port != state.plan.port)
            {
                return Err("公司 API 模式下请保留应用 TUN 和命令行使用的普通代理端口。如已切换模式，请刷新方案".into());
            }
            #[cfg(windows)]
            if action != "check"
                && (state.plan.codex_isp || state.active.as_ref().is_some_and(|a| a.plan.codex_isp))
                && (!plan.codex_isp || !plan.tun || plan.isp_port != state.plan.isp_port)
                && !crate::codex::in_company_mode()
            {
                return Err("请先切回公司 API，再解除 Codex 专用分流或更改固定 ISP 端口".into());
            }
            #[cfg(windows)]
            if plan.codex_isp || plan.codex_api {
                let sub = plan.codex_isp;
                set_codex_mode(&mut plan, sub);
            }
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
                        #[cfg(windows)]
                        if state.active.as_ref().is_some_and(|a| a.plan.codex_isp)
                            && !crate::codex::in_company_mode()
                        {
                            return Err("请先切回公司 API，避免在订阅会话运行时重启代理".into());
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

#[cfg(target_os = "macos")]
pub(super) fn mac_codex_apps(plan: &mut Plan, subscription: bool) {
    // Keep the desktop and its helpers ahead of user wildcard rules.
    let names = [
        "Codex.app",
        "ChatGPT.app",
        "Codex",
        "Codex Helper*",
        "ChatGPT",
    ];
    plan.apps
        .retain(|a| !names.iter().any(|name| a.path.eq_ignore_ascii_case(name)));
    plan.apps.splice(
        0..0,
        names.map(|name| super::AppRule {
            enabled: true,
            path: name.into(),
            target: if subscription { "isp" } else { "direct" }.into(),
        }),
    );
}

#[cfg(target_os = "macos")]
pub(crate) fn switch_codex(
    app: &AppHandle,
    subscription: bool,
    switch: impl FnOnce(u16) -> Result<crate::codex::profile::Change, String>,
) -> Result<(), String> {
    let controller = app.state::<Controller>();
    let mut state = controller.0.try_lock().map_err(|_| BUSY)?;
    let dir = root(app)?;
    state.init(&dir);
    if state.starting || exiting(app) {
        return Err(BUSY.into());
    }
    let before = state.plan.clone();
    let mut next = before.clone();
    let port = if subscription {
        let active = state
            .active
            .as_mut()
            .ok_or("请先启动 sing-box 和应用 TUN")?;
        if !active.running.alive()
            || !active.plan.tun
            || system::managed_tun_index() == 0
            || active.plan.isp_bypass
            || active.plan != before
            || !active.plan.system_proxy
            || !system::owned(&dir)
        {
            return Err("请先应用已保存的 TUN 和系统代理设置，并取消 ISP 熔断。".into());
        }
        let expected = active.landing_ip.ok_or("请先确认 ISP 预期出口")?;
        if system::egress(before.isp_port) != Some(expected) {
            return Err("ISP 出口核验失败，已保留公司配置".into());
        }
        before.isp_port
    } else {
        before.port
    };
    mac_codex_apps(&mut next, subscription);
    let change = switch(port)?;
    if let Err(error) = state.edit_live(&dir, "apps", next) {
        change.rollback()?;
        return Err(error);
    }
    if let Err(error) = change.commit() {
        state.edit_live(&dir, "apps", before)?;
        return Err(error);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl State {
    // A stopped plan has no retry deadline. Only startup, an unexpected exit
    // or a failed listener can schedule a new process.
    fn resume(&mut self, dir: &Path) -> Result<(), String> {
        let Some(mut plan) = self.preference.plan(&self.plan) else {
            return Ok(());
        };
        let use_system = plan.system_proxy || plan.clear_proxy;
        // Binding local ports is independent of committing Wi-Fi preferences.
        plan.system_proxy = false;
        plan.clear_proxy = false;
        self.notice.clear();
        let mut start = |plan: &Plan| {
            let source = self.source.as_ref().ok_or(NO_SOURCE)?;
            let cfg = compile(source, plan)?;
            let landing = source.landing_ip(&cfg);
            self.launch(dir, plan.clone(), &cfg, landing)
        };
        if let Err(error) = start(&plan) {
            if !plan.tun {
                return Err(error);
            }
            plan.tun = false;
            start(&plan)?;
            self.notice = format!("TUN 暂不可用，已启动普通双入口。{error}");
        }
        self.startup_error = false;
        self.resume_at = None;
        if !use_system {
            system::restore(dir)?;
        }
        Ok(())
    }

    fn reconcile_mac(&mut self, dir: &Path, refresh: bool) -> Result<(), String> {
        if !self.preference.auto_connect {
            return Ok(());
        }
        let now = std::time::Instant::now();
        if self.active.is_none() && self.resume_at.is_some_and(|at| now >= at) {
            self.starting = false;
            self.resume_at = Some(now + Duration::from_secs(10));
            self.resume(dir)?;
        }
        let Some(active) = &mut self.active else {
            return Ok(());
        };
        if refresh && active.plan == self.plan && active.plan.tun {
            let vpn = system::vpn_routes(true)?;
            let changed = active.config["inbounds"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| entry["tag"] == "app-tun")
                .is_some_and(|entry| entry["route_exclude_address"] != json!(vpn.exclude));
            if changed
                || system::managed_tun_index() == 0
                || super::mac_dns::resolver_changed(&active.config, &vpn)
            {
                let next = self.plan.clone();
                self.resume_at = Some(now);
                self.stop_for(dir, Some(&next))?;
                self.resume(dir)?;
            }
        }
        let active = self.active.as_mut().ok_or(NO_SOURCE)?;
        if self.plan.system_proxy || self.plan.clear_proxy {
            if !active.plan.system_proxy && !active.plan.clear_proxy {
                if !system::matches_plan(dir, &self.plan) {
                    if !system::restore(dir)? {
                        self.notice = "系统代理已被外部更改，等待手动确认".into();
                        return Ok(());
                    }
                    system::apply(dir, &self.plan)?;
                }
                active.plan.system_proxy = self.plan.system_proxy;
                active.plan.clear_proxy = self.plan.clear_proxy;
                if active.plan.tun == self.plan.tun {
                    self.notice.clear();
                }
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub fn monitor(app: AppHandle) {
    if tauri::is_dev() {
        return;
    }
    let Ok(dir) = root(&app) else { return };
    let recovered = super::mac_dns::restore(&dir);
    {
        let controller = app.state::<Controller>();
        let Ok(mut state) = controller.0.lock() else {
            return;
        };
        if let Err(e) = recovered {
            state.notice = e;
        }
        match startup::Preference::load(&dir) {
            Ok(pref) => state.preference = pref,
            Err(e) => {
                state.notice = e;
                state.startup_error = true;
            }
        }
        if state.preference.auto_connect {
            state.init(&dir);
            state.starting = true;
            state.resume_at = Some(std::time::Instant::now());
        } else if let Err(e) = system::restore(&dir) {
            state.notice = e;
        }
    }
    thread::spawn(move || watch(&app, &dir));
}

fn watch(app: &AppHandle, dir: &Path) {
    let controller = app.state::<Controller>();
    #[cfg(target_os = "macos")]
    let mut network = (crate::macos::wake_generation(), oc::instance());
    #[cfg(target_os = "macos")]
    let mut refresh = Some(std::time::Instant::now() + Duration::from_secs(15));
    #[cfg(target_os = "macos")]
    let mut health = system::ListenerHealth::default();
    #[cfg(target_os = "macos")]
    let mut dns_at = std::time::Instant::now() + Duration::from_secs(16);
    loop {
        if exiting(app) {
            thread::sleep(Duration::from_secs(2));
            continue;
        }
        if let Ok(mut state) = controller.0.try_lock() {
            state.reconcile(dir);
            #[cfg(target_os = "macos")]
            {
                let now = std::time::Instant::now();
                let current = (crate::macos::wake_generation(), oc::instance());
                if current != network {
                    network = current;
                    if let Some(a) = state.active.as_mut() {
                        drop(a.dns.take());
                    }
                    refresh = Some(now + Duration::from_secs(15));
                    dns_at = now + Duration::from_secs(16);
                }
                if let Some(a) = state.active.as_mut() {
                    if a.dns.as_mut().is_some_and(|g| !g.alive()) {
                        drop(a.dns.take());
                        dns_at = now + Duration::from_secs(2);
                    }
                }
                let due = refresh.is_some_and(|when| now >= when);
                if due {
                    // OC can still be waiting for authentication when the first
                    // refresh runs. Wait for its split routes before taking DNS.
                    refresh = None;
                    if current.1 == oc::Instance::Cli
                        && state
                            .active
                            .as_ref()
                            .is_some_and(|a| a.plan.tun && !super::mac_dns::has_office(&a.config))
                    {
                        refresh = Some(now + Duration::from_secs(10));
                        dns_at = now + Duration::from_secs(11);
                    }
                }
                if state.preference.auto_connect
                    && state
                        .active
                        .as_ref()
                        .is_some_and(|a| health.failed(&a.plan, now))
                {
                    let next = state.plan.clone();
                    state.resume_at = Some(now);
                    if let Err(e) = state.stop_for(dir, Some(&next)) {
                        state.notice = e;
                    }
                }
                if let Err(e) = state.reconcile_mac(dir, due) {
                    state.startup_error = state.active.is_none();
                    state.notice = e;
                }
                if now >= dns_at && !exiting(app) {
                    if let Some(a) = state
                        .active
                        .as_mut()
                        .filter(|a| a.plan.tun && a.dns.is_none())
                    {
                        match super::mac_dns::Guard::start(&a.config) {
                            Ok(guard) => a.dns = Some(guard),
                            Err(msg) => {
                                state.notice = msg;
                                dns_at = now + Duration::from_secs(60);
                            }
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(windows)]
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
        watch(&app, &dir);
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
        set_codex_mode(&mut original, true);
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
            plan.codex_api = false;
            plan.codex_isp = false;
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
            let matched = system::trace(plan.isp_port) == Some((ip, true));
            running.stop()?;
            println!(
                "gateway port={} https_ms={ms:?} pinned_jp={matched}",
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
        plan.codex_isp = false;
        plan.codex_api = false;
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
    fn provider_roundtrip_replaces_only_managed_app_rules() {
        let mut plan = Plan {
            system_proxy: true,
            ..Plan::default()
        };
        plan.apps.push(super::super::AppRule {
            enabled: true,
            path: "other.exe".into(),
            target: "isp".into(),
        });
        for sub in [true, false, false, true] {
            set_codex_mode(&mut plan, sub);
            assert!(plan.system_proxy && !plan.clear_proxy);
            assert!(plan.tun && plan.codex_api != sub && plan.codex_isp == sub);
            assert_eq!(plan.apps.len(), 3);
            assert_eq!(plan.apps[2].path, "other.exe");
            assert_eq!(plan.apps[2].target, "isp");
            assert!(plan.apps[..2]
                .iter()
                .all(|a| a.target == if sub { "isp" } else { "normal" }));
            plan = serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
        }
    }

    #[test]
    fn tun_allowlist_precedes_web_and_shared_dns_uses_direct_resolver() {
        let mut cfg = json!({"dns":{"servers":[{"tag":"local","type":"https"},
            {"tag":"remote","type":"https","detour":"proxy"}],"rules":[{"server":"remote"}]},
            "outbounds":[], "route":{"rules":[]}});
        install_codex_rules(&mut cfg, "work.example.invalid", true).unwrap();
        let apps = [
            ("selected.exe", "normal"),
            (r"C:\Work\tool.exe", "isp"),
            ("blocked.exe", "block"),
            ("manual.exe", "direct"),
        ]
        .map(|(path, target)| super::super::AppRule {
            enabled: true,
            path: path.into(),
            target: target.into(),
        });
        restrict_tun(&mut cfg, &apps, import::BROWSERS).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let sniff = rules.iter().position(|r| r["action"] == "sniff").unwrap();
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[1], udp_reentry_guard());
        assert!(sniff > 2);
        let core = regex::Regex::new(MANAGED_CORE).unwrap();
        assert!(core.is_match(
            r"C:\Users\user\AppData\Local\app.netdock.desktop\singbox\core\sing-box.exe"
        ));
        assert!(!core.is_match(r"D:\Other\sing-box.exe"));
        assert!(!core.is_match(r"C:\Games\game.exe"));
        let guard = &rules[sniff - 1];
        assert_eq!(guard["outbound"], "direct");
        assert_eq!(guard["rules"][0]["inbound"][0], "app-tun");
        assert_eq!(guard["rules"][1]["invert"], true);
        let patterns = guard["rules"][1]["process_path_regex"].as_array().unwrap();
        let allowed = |path: &str| {
            patterns.iter().any(|p| {
                regex::Regex::new(p.as_str().unwrap())
                    .unwrap()
                    .is_match(path)
            })
        };
        for path in [
            r"C:\Apps\Chrome.exe",
            r"C:\Work\tool.exe",
            "selected.exe",
            "blocked.exe",
        ] {
            assert!(allowed(path), "{path}");
        }
        for path in [
            "",
            r"D:\Work\tool.exe",
            r"D:\nodejs22\node.exe",
            "updater.exe",
            "manual.exe",
            "otherchrome.exe",
        ] {
            assert!(!allowed(path), "{path}");
        }
        let dns = &cfg["dns"]["rules"];
        assert_eq!(dns[0]["server"], "codex-office-dns");
        assert_eq!(dns[1]["server"], "codex-isp-dns");
        assert_eq!(dns[2], json!({"inbound":["app-tun"],"server":"local"}));
        assert_eq!(dns[3]["server"], "remote");
    }

    #[test]
    fn skydive_follows_the_package_and_extra_aliases_are_subscription_only() {
        let installed = r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0\app\resources\skydive\Skydive.exe";
        let alias = r"C:\Users\test\AppData\Local\Microsoft\WindowsApps\openai-skydive-taskbar.exe";
        for subscription in [true, false] {
            let mut cfg = json!({"dns":{"servers":[{"type":"https","detour":"proxy"}],"rules":[]},
                "outbounds":[], "route":{"rules":[]}});
            install_codex_rules(&mut cfg, "work.example.invalid", subscription).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let public = rules
                .iter()
                .find(|r| {
                    r["process_path_regex"][0] == CODEX_EXE
                        && r.get("ip_is_private").is_none()
                        && r.get("outbound").is_some()
                })
                .unwrap();
            let paths = &public["process_path_regex"];
            let re = regex::RegexSet::new(
                paths
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap()),
            )
            .unwrap();
            assert!(re.is_match(installed));
            assert_eq!(
                public["outbound"],
                if subscription { "isp" } else { "proxy" }
            );
            assert_eq!(re.is_match(alias), subscription);
            assert_eq!(re.is_match("Skydive.exe"), subscription);
            assert_eq!(
                re.is_match(r"D:\Codex\resources\skydive\SKYDIVE.EXE"),
                subscription
            );
            assert!(!re.is_match(r"D:\other\Skydive.exe"));
            assert!(!re.is_match(r"D:\other\MySkydive.exe"));
            assert!(rules
                .iter()
                .filter(|r| r["process_path_regex"][0] == CODEX_EXE)
                .all(|r| r["process_path_regex"] == *paths));
        }
    }

    #[test]
    fn codex_priority_wins_over_normal_direct_and_isp_domains() {
        let mut cfg = json!({"dns":{"servers":[
            {"type":"https","tag":"remote","detour":"proxy","server":"dns.example.invalid"}
        ],"rules":[{"domain_keyword":["chatgpt.com"],"server":"remote"}]},"outbounds":[],
            "route":{"rules":[{"inbound":["normal"],"outbound":"direct"}]}});
        let mut api = cfg.clone();
        install_codex_rules(&mut api, "work.example.invalid", false).unwrap();
        assert_eq!(api["dns"]["rules"][0]["server"], "codex-office-dns");
        assert_eq!(api["dns"]["servers"][1]["detour"], "isp");
        assert_eq!(api["dns"]["rules"][1]["server"], "codex-isp-dns");
        assert_eq!(api["route"]["rules"][3]["outbound"], "codex-office");
        for index in [4, 5] {
            assert_eq!(api["route"]["rules"][index]["outbound"], "proxy");
        }
        assert_eq!(api["route"]["rules"][8]["outbound"], "isp");
        assert_eq!(api["route"]["rules"][11]["outbound"], "isp");
        install_codex_rules(&mut cfg, "work.example.invalid", true).unwrap();
        let rules = &cfg["route"]["rules"];
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[1]["ip_is_private"], true);
        assert_eq!(rules[2]["action"], "reject");
        assert_eq!(rules[3]["outbound"], "codex-office");
        assert_eq!(rules[4]["outbound"], "isp");
        assert_eq!(rules[6]["action"], "sniff");
        assert_eq!(rules[7]["action"], "reject");
        assert_eq!(rules[8]["domain_suffix"], json!(ISP_WEB_DOMAINS));
        assert_eq!(rules[8]["outbound"], "isp");
        assert_eq!(rules[9]["ip_is_private"], true);
        assert_eq!(rules[11]["inbound"], json!(["fixed"]));
        assert_eq!(rules[11]["outbound"], "isp");
        assert_eq!(rules[12]["outbound"], "direct");
        let re = regex::RegexSet::new(
            rules[4]["process_path_regex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap()),
        )
        .unwrap();
        assert!(re.is_match(r"C:\Program Files\WindowsApps\app\ChatGPT.exe"));
        assert!(re.is_match(r"C:\tools\CoDeX.exe"));
        assert!(!re.is_match(r"C:\tools\othercodex.exe"));
        assert!(re.is_match(r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1215.0_x64__2p2nqsd0c76g0\app\resources\cua_node\bin\node.exe"));
        assert!(re.is_match(r"D:\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1130-87-0_26.1130.87.0_x64__3k8sg7r9htsxt\dependencies\native\powershell\pwsh.exe"));
        assert!(!re.is_match(r"C:\Program Files\PowerShell\7\pwsh.exe"));
        assert!(!re.is_match(r"D:\nodejs22\node.exe"));
        assert_eq!(cfg["dns"]["rules"][0]["server"], "codex-office-dns");
        assert_eq!(cfg["dns"]["rules"][1]["server"], "codex-isp-dns");
        assert_eq!(
            cfg["dns"]["rules"][1]["domain_suffix"],
            rules[8]["domain_suffix"]
        );
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "isp");
        assert_eq!(cfg["dns"]["independent_cache"], true);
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
        for subscription in [true, false] {
            set_codex_mode(&mut plan, subscription);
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
            if !subscription {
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
    #[ignore = "uses the installed pinned core with loopback-only mock outbounds"]
    fn local_codex_hostname_routing() -> Result<(), String> {
        for subscription in [true, false] {
            for role in ["unlisted", "desktop", "browser"] {
                mock_codex_routes(subscription, role)?;
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "local saved split rules against loopback outbounds, no adapter changes"]
    fn local_browser_policy() -> Result<(), String> {
        for subscription in [true, false] {
            mock_codex_routes(subscription, "configured")?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "pinned core, real saved policy, loopback only, no download or adapter"]
    fn local_steam_policy() -> Result<(), String> {
        mock_codex_routes(true, "steam")?;
        mock_codex_routes(false, "steam-global")?;
        mock_codex_routes(false, "steam-direct")
    }

    fn mock_codex_routes(subscription: bool, role: &str) -> Result<(), String> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Instant;
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let exe = storage::exe(&dir);
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (normal, tun, isp, other) = (bind(), bind(), bind(), bind());
        let (proxy, office) = (bind(), bind());
        let port = |s: &TcpListener| s.local_addr().unwrap().port();
        let ports = [port(&normal), port(&tun)];
        // Reproduce all managed inbound tags without creating an adapter. No
        // outbound can leave localhost, even on an unexpected routing result.
        let mut cfg = json!({
            "inbounds":[
                {"type":"mixed","tag":"normal","listen":"127.0.0.1","listen_port":ports[0]},
                {"type":"mixed","tag":"wininet","listen":system::MANAGED_IP,"listen_port":ports[0]},
                {"type":"mixed","tag":"app-tun","listen":"127.0.0.1","listen_port":ports[1]}
            ],
            "outbounds":[
                {"type":"http","tag":ISP_CHAIN,"server":"127.0.0.1","server_port":port(&isp)},
                isp_selector(false),
                {"type":"http","tag":"direct","server":"127.0.0.1","server_port":port(&other)},
                {"type":"http","tag":"test-node","server":"127.0.0.1","server_port":port(&proxy)},
                {"type":"selector","tag":"proxy","outbounds":["test-node"],"default":"test-node"}
            ],
            "dns":{"servers":[{"tag":"remote","type":"https","server":"127.0.0.1","detour":"proxy"},
                {"tag":"local","type":"https","server":"127.0.0.1"}],"rules":[]},
            "route":{"rules":[
                {"domain_suffix":["cn"],"outbound":"direct"},
                {"inbound":["normal","app-tun","wininet"],"outbound":"proxy"}
            ]}
        });
        install_codex_rules(&mut cfg, "office.example.invalid", subscription)?;
        let desktop = role == "desktop";
        let client = std::env::current_exe().unwrap();
        let matcher = format!("(?i)^{}$", regex::escape(&client.to_string_lossy()));
        restrict_tun(
            &mut cfg,
            &[],
            if role == "browser" {
                &matcher
            } else {
                import::BROWSERS
            },
        )?;
        if desktop {
            for rule in cfg["route"]["rules"].as_array_mut().unwrap() {
                if rule["process_path_regex"][0] == CODEX_EXE {
                    rule["process_path_regex"] = json!([matcher]);
                }
            }
        }
        let office_out = cfg["outbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|out| out["tag"] == "codex-office")
            .unwrap();
        *office_out = json!({"type":"http","tag":"codex-office","server":"127.0.0.1","server_port":port(&office)});
        let mut live_plan = None;
        let steam_client = role.starts_with("steam");
        if role == "configured" || steam_client {
            let (source, mut plan) = storage::load(&dir)?;
            set_codex_mode(&mut plan, subscription);
            plan.system_proxy = true;
            plan.clear_proxy = false;
            if steam_client {
                plan.route_mode = role.strip_prefix("steam-").unwrap_or("rule").into();
            }
            plan.domains.push(super::super::DomainRule {
                kind: "suffix".into(),
                suffix: "member.example.invalid".into(),
                target: "isp".into(),
                enabled: true,
            });
            if role == "configured" && std::env::var_os("NETDOCK_CHECK_BILIBILI").is_some() {
                let bili = plan
                    .domains
                    .iter_mut()
                    .find(|d| d.suffix.contains("bilibili"))
                    .ok_or("missing site fixture")?;
                bili.enabled = true;
            }
            let mut compiled = compile(&source, &plan)?;
            fallback::check(&exe, &compiled, &plan)?;
            cfg["outbounds"].as_array_mut().unwrap().extend([
                json!({"type":"http","tag":"normal-direct","server":"127.0.0.1","server_port":port(&other)}),
                compiled["outbounds"].as_array().unwrap().iter().find(|o|o["tag"]=="nd-provider").unwrap().clone()
            ]);
            live_plan = Some((source, plan));
            // Retain imported SRS predicates and priority. Remove network resolution
            // and use only mock transports, including the office gateway.
            let rules = compiled["route"]["rules"].as_array_mut().unwrap();
            rules.retain(|r| r["action"] != "resolve");
            for r in rules {
                if r["outbound"].as_str().is_some_and(|s| s.starts_with("oc-")) {
                    r["outbound"] = json!("codex-office");
                } else if r["outbound"] == "codex-office" {
                    r["domain"] = json!(["office.example.invalid"]);
                }
            }
            let raw = compiled["route"].to_string().replace(
                &json!(if steam_client {
                    steam::CLIENT
                } else {
                    import::BROWSERS
                })
                .to_string(),
                &json!(matcher).to_string(),
            );
            cfg["route"] = serde_json::from_str(&raw).unwrap();
            cfg["route"]
                .as_object_mut()
                .unwrap()
                .remove("default_domain_resolver");
            cfg["route"]
                .as_object_mut()
                .unwrap()
                .remove("auto_detect_interface");
        }
        let mut original = cfg.clone();
        let session = runtime::live::Session::prepare(&dir, &mut cfg)?;
        runtime::check(&exe, &cfg)?;
        drop((normal, tun));
        let mut core = runtime::start(&exe, &cfg, false, ports)?;
        for server in [&isp, &other, &proxy, &office] {
            server.set_nonblocking(true).unwrap();
        }
        let check_port =
            |inlet, host: &str, remote_port: u16, sniff: bool, expected: &TcpListener| {
                let mut socket = if inlet == 0 {
                    TcpStream::connect((system::MANAGED_IP, ports[0]))
                } else {
                    TcpStream::connect(("127.0.0.1", inlet))
                }
                .unwrap();
                let dest = if sniff {
                    format!("192.0.2.10:{remote_port}")
                } else {
                    format!("{host}:{remote_port}")
                };
                write!(socket, "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n").unwrap();
                if sniff && remote_port != 80 {
                    // Generate a real SNI ClientHello in memory, never contact the site.
                    let mut hello = std::io::Cursor::new(Vec::new());
                    let _ = native_tls::TlsConnector::new()
                        .unwrap()
                        .connect(host, &mut hello);
                    assert_eq!(hello.get_ref().first(), Some(&22));
                    socket.write_all(hello.get_ref()).unwrap();
                } else if sniff {
                    write!(socket, "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
                }
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    for listener in [&isp, &other, &proxy, &office] {
                        if let Ok((peer, _)) = listener.accept() {
                            // Windows can inherit the listener's nonblocking mode.
                            // Wait for the CONNECT line even if accept won the race.
                            peer.set_nonblocking(false).unwrap();
                            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                            let mut line = String::new();
                            BufReader::new(peer).read_line(&mut line).unwrap();
                            assert!(line.starts_with("CONNECT "));
                            let name = |l: &TcpListener| {
                                if port(l) == port(&isp) {
                                    "ISP"
                                } else if port(l) == port(&proxy) {
                                    "Proxy"
                                } else if port(l) == port(&other) {
                                    "Direct"
                                } else {
                                    "Office"
                                }
                            };
                            assert_eq!(
                                name(listener),
                                name(expected),
                                "unexpected exit for {host} on {inlet} in {role}"
                            );
                            return;
                        }
                    }
                    assert!(Instant::now() < deadline, "no mock connection for {host}");
                    thread::sleep(Duration::from_millis(20));
                }
            };
        let check = |inlet, host: &str, sniff: bool, expected: &TcpListener| {
            check_port(inlet, host, if sniff { 80 } else { 443 }, sniff, expected)
        };
        if steam_client {
            for inlet in [ports[0], 0, ports[1]] {
                let web = if inlet == ports[0] && role == "steam-direct" {
                    &other
                } else {
                    &proxy
                };
                for host in [
                    "store.steampowered.com",
                    "steamcommunity.com",
                    "login.steampowered.com",
                    "api.steampowered.com",
                ] {
                    check(inlet, host, false, web);
                }
                check(inlet, "steamcommunity.com", true, web);
                check_port(inlet, "store.steampowered.com", 443, true, web);
                check_port(inlet, "cmp2-hkg1.steamserver.net", 27024, false, web);
                check_port(inlet, "cmp2-hkg1.steamserver.net", 27024, true, web);
                for host in [
                    "cache2-tpe-twds.steamcontent.com",
                    "alibaba.cdn.steampipe.steamcontent.com",
                    "dl.steam.clngaa.com",
                    "st.dl.eccdnx.com",
                    "xz.pphimalayanrt.com",
                    "steampipe.akamaized.net",
                    "client-update.fastly.steamstatic.com",
                    "cdn.steamusercontent.com",
                    "new-cdn.invalid",
                    "store.steampowered.com.evil.invalid",
                    "other.steampowered.com",
                    "192.0.2.20",
                    "[2001:db8::1]",
                ] {
                    check(inlet, host, false, &other);
                }
                check(inlet, "cache1-tpe-twds.steamcontent.com", true, &other);
                check_port(inlet, "dl.steam.clngaa.com", 443, true, &other);
                check_port(inlet, "new-mirror.invalid", 443, true, &other);
                check(inlet, "unknown.example.invalid", true, &other);
                check_port(inlet, "192.0.2.30", 27024, false, &other);
            }
            if role == "steam" {
                if let Ok(hosts) = std::env::var("NETDOCK_STEAM_DOWNLOAD_HOSTS") {
                    for host in hosts.split(',') {
                        assert!(host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')));
                        check(ports[0], host, false, &other);
                        check_port(ports[1], host, 443, true, &other);
                    }
                    println!(
                        "Steam download hosts via CONNECT and SNI: {}",
                        hosts.split(',').count()
                    );
                }
            }
            return core.stop();
        }
        let public = if subscription || !desktop {
            &isp
        } else {
            &proxy
        };
        let ordinary = if desktop { public } else { &proxy };
        let unrelated = if role == "unlisted" { &other } else { ordinary };
        check(ports[0], "office.example.invalid", false, &office);
        check(ports[0], "api.openai.com", false, public);
        check(ports[0], "chatgpt.com", false, public);
        if role != "configured" {
            check(ports[0], "notopenai.com", false, ordinary);
        }
        check(ports[0], "www.google.com", false, ordinary);
        let web = if role == "unlisted" { &other } else { public };
        check(ports[1], "chatgpt.com", true, web);
        check(ports[1], "chatgpt.com", false, web);
        if role != "configured" {
            check(ports[1], "chatgpt.com.example.invalid", true, unrelated);
        }
        check(ports[1], "www.google.com", true, unrelated);
        for host in ["chatgpt.com", "gemini.google.com", "tw.manhuagui.com"] {
            check(0, host, false, web);
            check(ports[1], host, true, web);
        }
        check(0, "www.google.com", false, unrelated);
        if role == "configured" {
            check(ports[0], "cache1-sgp1.steamcontent.com", false, &other);
            check(0, "client-update.akamai.steamstatic.com", false, &other);
            check(0, "www.baidu.com", false, &other);
            check(ports[1], "www.baidu.com", true, &other);
            check(0, "member.example.invalid", false, &isp);
            check(ports[1], "www.member.example.invalid", true, &isp);
            let (source, mut plan) = live_plan.unwrap();
            if std::env::var_os("NETDOCK_CHECK_BILIBILI").is_some() {
                for host in [
                    "www.bilibili.com",
                    "api.bilibili.com",
                    "i0.hdslb.com",
                    "upos-sz.bilivideo.com",
                    "api.biliapi.net",
                    "b23.tv",
                ] {
                    check(ports[0], host, false, &proxy);
                    check(0, host, false, &proxy);
                    check_port(ports[1], host, 443, true, &proxy);
                }
            }
            let mut apply = |plan: &Plan| -> Result<(), String> {
                let next = compile(&source, plan)?;
                session.update(&mut original, &next, || Ok(()))?;
                thread::sleep(Duration::from_millis(250));
                assert!(core.alive());
                Ok(())
            };
            plan.route_mode = "global".into();
            apply(&plan)?;
            check(ports[0], "www.baidu.com", false, &proxy);
            check(0, "www.baidu.com", false, &other);
            plan.route_mode = "direct".into();
            apply(&plan)?;
            check(ports[0], "www.google.com", false, &other);
            check(0, "www.google.com", false, &proxy);
            plan.route_mode = "rule".into();
            apply(&plan)?;
            check(ports[0], "www.baidu.com", false, &other);
            // Same worker, real pinned core, fake outbounds only. A disabled
            // priority must reveal the original domestic direct policy.
            plan.domains
                .retain(|d| d.suffix == "member.example.invalid");
            plan.domains.insert(
                0,
                super::super::DomainRule {
                    kind: "keyword".into(),
                    suffix: "bilibili.com".into(),
                    target: "normal".into(),
                    enabled: true,
                },
            );
            apply(&plan)?;
            for inlet in [ports[0], 0, ports[1]] {
                check(inlet, "www.bilibili.com", inlet == ports[1], &proxy);
            }
            plan.domains[0].enabled = false;
            apply(&plan)?;
            check(0, "www.bilibili.com", false, &other);
            check(0, "member.example.invalid", false, &isp);
            plan.domains[0].enabled = true;
            plan.domains.insert(
                0,
                super::super::DomainRule {
                    kind: "full".into(),
                    suffix: "www.bilibili.com".into(),
                    target: "direct".into(),
                    enabled: true,
                },
            );
            apply(&plan)?;
            check(0, "www.bilibili.com", false, &other);
            check(0, "api.bilibili.com", false, &proxy);
            plan.domains.swap(0, 1);
            apply(&plan)?;
            check_port(ports[1], "www.bilibili.com", 443, true, &proxy);
            let base = plan.base_rules.as_mut().unwrap();
            for row in base
                .iter_mut()
                .filter(|r| r.kind == "set" && r.value == "geosite-cn")
            {
                row.target = "normal".into();
            }
            apply(&plan)?;
            check(0, "www.baidu.com", false, &proxy);
            plan.apps.push(super::super::AppRule {
                enabled: true,
                path: client.to_string_lossy().into_owned(),
                target: "direct".into(),
            });
            apply(&plan)?;
            check(ports[0], "www.google.com", false, &other);
            plan.apps.last_mut().unwrap().enabled = false;
            apply(&plan)?;
            check(ports[0], "www.google.com", false, &proxy);
        } else {
            check(
                0,
                "www.example.cn",
                false,
                if desktop { public } else { &other },
            );
        }
        check(0, "office.example.invalid", false, &office);
        if subscription && (desktop || role == "browser") {
            let temp =
                std::env::temp_dir().join(format!("netdock-bypass-{}", uuid::Uuid::new_v4()));
            let mut state = State {
                source: Some(import::tests::profile()),
                active: Some(Active {
                    landing_ip: None,
                    id: uuid::Uuid::new_v4(),
                    sample: Default::default(),
                    running: core,
                    rules: session,
                    ipv6: None,
                    plan: Plan::default(),
                    config: original.clone(),
                }),
                ..Default::default()
            };
            let on = Plan {
                isp_bypass: true,
                ..Default::default()
            };
            // A failed save must also undo the live selector change.
            fs::write(&temp, b"not a directory").unwrap();
            assert!(state.edit_live(&temp, "ispBypass", on.clone()).is_err());
            fs::remove_file(&temp).unwrap();
            check(ports[1], "chatgpt.com", true, &isp);
            state.edit_live(&temp, "ispBypass", on)?;
            check(ports[1], "chatgpt.com", true, &proxy);
            check(
                0,
                "www.example.cn",
                false,
                if desktop { &proxy } else { &other },
            );
            check(0, "office.example.invalid", false, &office);
            state.edit_live(&temp, "ispBypass", Plan::default())?;
            check(ports[1], "chatgpt.com", true, &isp);
            let active = state.active.as_mut().unwrap();
            assert!(active.config == original && !active.plan.isp_bypass);
            fs::remove_file(temp.join(storage::PLAN)).unwrap();
            fs::remove_dir(temp).unwrap();
            return active.running.stop();
        }
        core.stop()
    }

    #[test]
    #[ignore = "current local configuration; isolated loopback ports only, test process replaces the target matcher"]
    fn local_codex_proxy_check() -> Result<(), String> {
        isolated_codex_check(false, true)
    }

    #[test]
    #[ignore = "isolated domain fallback using Cloudflare Trace instead of an account endpoint"]
    fn local_codex_domain_check() -> Result<(), String> {
        isolated_codex_check(true, true)
    }

    #[test]
    #[ignore = "validate company mode on the saved network with isolated listeners"]
    fn local_api_browser_check() -> Result<(), String> {
        isolated_codex_check(true, false)
    }

    fn isolated_codex_check(domain: bool, subscription: bool) -> Result<(), String> {
        isolated_codex_order(domain, subscription, false)
    }

    #[test]
    #[ignore = "probe the priority route before the dedicated port on a fresh chain"]
    fn local_api_browser_first() -> Result<(), String> {
        isolated_codex_order(true, false, true)
    }

    fn isolated_codex_order(
        domain: bool,
        subscription: bool,
        browser_first: bool,
    ) -> Result<(), String> {
        let dir = PathBuf::from(std::env::var_os("NETDOCK_CHECK_DIR").ok_or("missing data root")?);
        let (source, mut plan) = storage::load(&dir)?;
        set_codex_mode(&mut plan, subscription);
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
        install_codex_rules(&mut cfg, "test.invalid", subscription)?;
        for r in cfg["route"]["rules"].as_array_mut().unwrap().iter_mut() {
            if domain && r["domain_suffix"] == json!(ISP_WEB_DOMAINS) {
                r["domain_suffix"] = json!(["cloudflare.com"]);
            } else if !domain && r["process_path_regex"][0] == CODEX_EXE {
                r["process_path_regex"][0] = json!(r"(?i)(^|\\)curl\.exe$");
            }
        }
        runtime::check(&exe, &cfg)?;
        drop((a, b));
        let mut active = Active {
            landing_ip: source.landing_ip(&cfg),
            id: uuid::Uuid::new_v4(),
            ipv6: None,
            sample: Default::default(),
            running: runtime::start(&exe, &cfg, false, [plan.port, plan.isp_port])?,
            rules: Default::default(),
            plan,
            config: cfg,
        };
        thread::sleep(Duration::from_secs(4));
        let fixed = route(&mut active).ok_or("no ISP reference")?;
        let ordinary = CodexRoute {
            port: active.plan.port,
            ..fixed
        };
        println!(
            "Isolated listeners: normal={} fixed={}",
            ordinary.port, fixed.port
        );
        // A missing trace may be transient. Never accept a different IP or
        // region on the strength of a subsequent successful request.
        let check = |route: CodexRoute| {
            let mut sample = system::trace(route.port);
            if sample.is_none() {
                println!("Trace unavailable on port {}, retrying once", route.port);
                sample = system::trace(route.port);
            }
            match sample {
                Some((ip, true)) if ip == route.ip => "match",
                Some(_) => "wrong exit",
                None => "unavailable",
            }
        };
        let (fixed_ok, ordinary_ok) = if browser_first {
            let priority = check(ordinary);
            (check(fixed), priority)
        } else {
            (check(fixed), check(ordinary))
        };
        active.running.stop()?;
        assert!(
            fixed_ok == "match" && ordinary_ok == "match",
            "JP checks: dedicated={fixed_ok}, priority={ordinary_ok}"
        );
        Ok(())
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
        // Exercise general TUN on/off independently of the saved provider.
        plan.codex_api = false;
        plan.codex_isp = false;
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
