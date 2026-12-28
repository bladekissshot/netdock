//! Read-only adapter for the v2rayN 7.22.x SQLite schema and its active sing-box
//! route/DNS template. Only catalog is intended for IPC. The rest contains secrets.
use super::{BaseRule, Plan};
mod landings;
pub(super) mod live;
pub(super) mod pool;
mod routes;
use regex::{Regex, RegexBuilder};
pub use routes::materialize;
use rusqlite::{Connection, OpenFlags, Row};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

type Result<T> = std::result::Result<T, String>;
const SOURCE: &str = "无法只读导入 v2rayN 配置，请核对 7.22.x 数据目录与当前 sing-box 方案";
const LAYOUT: &str = "当前方案缺少可识别的双入口、规则或 ISP 代理链，请核对 v2rayN 生成配置";
const GROUP: &str = "无法还原 ISP 组、订阅筛选条件或 SOCKS5 落地，已保留原方案";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    // Derived only. Never forward the persisted profile to the WebView.
    #[serde(skip)]
    pub catalog: Value,
    #[serde(skip)]
    pub oc_domains: Vec<String>,
    pub subscriptions: Vec<Value>,
    default_node: String,
    nodes: Vec<Record>,
    isp_source: String,
    isp_filter: String,
    landing: String,
    routing_archive: Vec<Value>,
    pub template: Value,
    #[serde(skip)]
    isp: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    id: String,
    name: String,
    subscription: String,
    managed: bool,
    // The gateway hostname and its public exit can differ. Keep the pin out
    // of the SOCKS outbound passed to sing-box.
    #[serde(
        default,
        rename = "expectedIp",
        skip_serializing_if = "Option::is_none"
    )]
    expected_ip: Option<std::net::IpAddr>,
    outbound: Value,
}

pub struct Node {
    pub name: String,
    pub outbound: Value,
}

impl Snapshot {
    // Local trust is specific to the transport endpoint, never a subscription
    // name or position. A rotated key is a verification failure, not a signal
    // to retry the same connection with certificate checks disabled.
    #[cfg(target_os = "macos")]
    pub(super) fn apply_pins(&mut self, dir: &Path) -> Result<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let file = dir.join("tls-pins.local.json");
        let invalid = "无法读取本机线路公钥";
        if !file.try_exists().map_err(|_| invalid)? {
            return Ok(());
        }
        let pins: Vec<(String, u16, String, String)> = super::storage::read(&file)?;
        let mut index = BTreeMap::new();
        for (server, port, sni, key) in pins {
            if STANDARD.decode(&key).map_err(|_| invalid)?.len() != 32
                || index.insert((server, port, sni), key).is_some()
            {
                return Err(invalid.into());
            }
        }
        for record in &mut self.nodes {
            let o = &mut record.outbound;
            if o["type"] != "anytls" || o["tls"]["insecure"] != true {
                continue;
            }
            let Some(port) = o["server_port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
            else {
                continue;
            };
            let endpoint = (
                string(&o["server"])?.to_owned(),
                port,
                o["tls"]["server_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
            if let Some(key) = index.get(&endpoint) {
                o["tls"]["certificate_public_key_sha256"] = json!([key]);
                o["tls"]["insecure"] = json!(false);
            }
        }
        Ok(())
    }
    // Return only the requested paths. No routing rules, active selectors or
    // fallback to a direct connection belong in a connectivity sample.
    pub(super) fn probe_paths(
        &self,
        ids: &[String],
        landing: Option<&str>,
    ) -> Result<(Vec<Value>, Vec<String>)> {
        const INVALID: &str = "测试线路已变化，请刷新节点列表";
        if !(1..=8).contains(&ids.len()) || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err("每次可并行测试 1 至 8 条不同线路".into());
        }
        let records: BTreeMap<_, _> = self
            .nodes
            .iter()
            .map(|r| (r.id.as_str(), &r.outbound))
            .collect();
        let endpoint = landing
            .map(|id| {
                records
                    .get(id)
                    .copied()
                    .filter(|n| n["type"] == "socks")
                    .ok_or(INVALID)
            })
            .transpose()?;
        let auto = endpoint.is_some() && ids.len() == 1 && ids[0].is_empty();
        let mut out = Vec::new();
        let mut targets = Vec::new();
        for (i, id) in (if auto { &self.isp } else { ids }).iter().enumerate() {
            if !auto
                && !array(&self.catalog[if endpoint.is_some() { "isp" } else { "nodes" }])?
                    .iter()
                    .any(|n| n["id"] == *id)
            {
                return Err(INVALID.into());
            }
            let mut hop = records.get(id.as_str()).copied().ok_or(INVALID)?.clone();
            let mut target = format!("hop-{i}");
            hop["tag"] = json!(target);
            out.push(hop);
            if let Some(landing) = endpoint {
                let mut end = landing.clone();
                end["detour"] = json!(target);
                target = format!("path-{i}");
                end["tag"] = json!(target);
                out.push(end);
            }
            targets.push(target);
        }
        if auto {
            out.push(json!({"type":"urltest","tag":"auto","outbounds":targets,
                "url":"https://www.google.com/generate_204"}));
            targets = vec!["auto".into()];
        }
        Ok((out, targets))
    }

    // Manual entries may belong to a subscription folder. They are not
    // replaced during refresh and do not count towards its downloaded nodes.
    pub(super) fn subscription_counts(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for node in self.nodes.iter().filter(|n| n.managed) {
            *counts.entry(node.subscription.as_str()).or_default() += 1;
        }
        counts
    }
}

fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or_else(|| LAYOUT.into())
}
fn string(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LAYOUT.into())
}
fn read_json(path: &Path) -> Result<Value> {
    if fs::metadata(path).map_err(|_| SOURCE)?.len() > 16 * 1024 * 1024 {
        return Err("配置文件过大，已停止导入".into());
    }
    let raw = zeroize::Zeroizing::new(fs::read(path).map_err(|_| SOURCE)?);
    serde_json::from_slice(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw))
        .map_err(|_| SOURCE.into())
}
fn label(raw: &str, fallback: &str, sensitive: &Regex) -> String {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_control) || sensitive.is_match(s) {
        fallback.to_owned()
    } else {
        s.chars().take(96).collect()
    }
}

struct Profile {
    id: String,
    kind: i32,
    name: String,
    subscription: String,
    managed: bool,
    extra: Value,
    outbound: Value,
}
impl Profile {
    fn read(row: &Row<'_>) -> Result<Self> {
        let get = |key: &str| -> String {
            row.get::<_, Option<String>>(key)
                .ok()
                .flatten()
                .unwrap_or_default()
        };
        let id = get("IndexId");
        let kind = row.get("ConfigType").map_err(|_| SOURCE)?;
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SOURCE.into());
        }
        let extra: Value = match get("ProtoExtra").as_str() {
            "" => Value::Null,
            raw => serde_json::from_str(raw).map_err(|_| SOURCE)?,
        };
        let mut outbound = Value::Null;
        if !matches!(kind, 101 | 102) {
            let server = get("Address");
            let port: u16 = row.get("Port").map_err(|_| SOURCE)?;
            let password = get("Password");
            let insecure = get("AllowInsecure").eq_ignore_ascii_case("true");
            let protocol = match kind {
                11 => "anytls",
                5 => "vless",
                4 => "socks",
                10 => "http",
                _ => return Err("存在尚未支持的节点协议，无法无损导入".into()),
            };
            if server.is_empty()
                || port == 0
                || !matches!(get("Network").as_str(), "" | "tcp" | "raw")
                || !get("Cert").is_empty()
                || !get("CertSha").is_empty()
                || !get("EchConfigList").is_empty()
                || !get("VerifyPeerCertByName").is_empty()
                || !get("Finalmask").is_empty()
                || !get("Mldsa65Verify").is_empty()
            {
                return Err("存在缺失参数、特殊传输或附加证书，已停止导入".into());
            }
            outbound = json!({"type":protocol,"server":server,"server_port":port});
            let security = get("StreamSecurity");
            let sni = get("Sni");
            if matches!(security.as_str(), "tls" | "reality") {
                let mut tls = json!({"enabled":true,"insecure":insecure});
                if !sni.is_empty() {
                    tls["server_name"] = json!(sni);
                }
                let fp = get("Fingerprint");
                if !fp.is_empty() {
                    tls["utls"] = json!({"enabled":true,"fingerprint":fp});
                }
                let alpn = get("Alpn");
                if !alpn.is_empty() {
                    tls["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
                }
                outbound["tls"] = tls;
            } else if !security.is_empty() {
                return Err("不支持该节点的传输安全设置".into());
            }
            match kind {
                11 if security == "tls" && !password.is_empty() => {
                    outbound["password"] = json!(password)
                }
                5 if security == "reality"
                    && !password.is_empty()
                    && !get("PublicKey").is_empty()
                    && matches!(extra["VlessEncryption"].as_str(), None | Some("none" | "")) =>
                {
                    outbound["uuid"] = json!(password);
                    outbound["flow"] = json!(extra["Flow"].as_str().unwrap_or_default());
                    outbound["tls"]["reality"] = json!({"enabled":true,"public_key":get("PublicKey"),"short_id":get("ShortId")});
                }
                4 | 10 if security != "reality" => {
                    if kind == 4 {
                        outbound["version"] = json!("5");
                    }
                    outbound["username"] = json!(get("Username"));
                    outbound["password"] = json!(password);
                }
                _ => return Err("节点参数不完整，无法建立等价的安全连接".into()),
            }
        }
        Ok(Self {
            id,
            kind,
            name: get("Remarks"),
            subscription: get("Subid"),
            managed: row
                .get::<_, Option<i32>>("IsSub")
                .map_err(|_| SOURCE)?
                .unwrap_or(0)
                == 1,
            extra,
            outbound,
        })
    }
}

fn resolve_chain<'a>(profiles: &'a [Profile], core: &Value) -> Result<(&'a Profile, &'a Profile)> {
    let active = array(&core["outbounds"])?
        .iter()
        .find(|o| o["type"] == "socks")
        .ok_or(GROUP)?;
    let mut matches = profiles
        .iter()
        .filter(|p| p.kind == 102)
        .filter_map(|chain| {
            let (group_id, landing_id) = chain.extra["ChildItems"]
                .as_str()
                .and_then(|ids| ids.split_once(','))?;
            let group = profiles
                .iter()
                .find(|p| p.id == group_id && p.kind == 101)?;
            let landing = profiles
                .iter()
                .find(|p| p.id == landing_id && p.kind == 4)?;
            same_landing(active, &landing.outbound).then_some((landing, group))
        });
    let selected = matches.next().ok_or(GROUP)?;
    if matches.next().is_some() {
        return Err(GROUP.into());
    }
    Ok(selected)
}

fn same_landing(a: &Value, b: &Value) -> bool {
    ["server", "server_port", "username", "password"]
        .iter()
        .all(|k| a[*k] == b[*k])
}

pub fn read(dir: &Path) -> Result<Snapshot> {
    let gui = read_json(&dir.join("guiConfigs/guiNConfig.json"))?;
    let current = string(&gui["IndexId"])?;
    let core = read_json(&dir.join("binConfigs/config.json"))?;
    let mut db = Connection::open_with_flags(
        dir.join("guiConfigs/guiNDB.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|_| SOURCE)?;
    let tx = db.transaction().map_err(|_| SOURCE)?;
    let mut subscriptions = Vec::new();
    {
        let mut q = tx
            .prepare("SELECT Id, Remarks, Url, COALESCE(UserAgent,''), COALESCE(Filter,'') FROM SubItem WHERE Enabled = 1 ORDER BY Sort, rowid")
            .map_err(|_| SOURCE)?;
        let mut rows = q.query([]).map_err(|_| SOURCE)?;
        while let Some(row) = rows.next().map_err(|_| SOURCE)? {
            let id: String = row.get(0).map_err(|_| SOURCE)?;
            let name: String = row.get(1).map_err(|_| SOURCE)?;
            let url: String = row.get(2).map_err(|_| SOURCE)?;
            let agent: String = row.get(3).map_err(|_| SOURCE)?;
            let filter: String = row.get(4).map_err(|_| SOURCE)?;
            subscriptions
                .push(json!({"id":id,"name":name,"url":url,"userAgent":agent,"filter":filter}));
        }
    }
    let mut profiles = Vec::new();
    {
        let mut q = tx
            .prepare("SELECT * FROM ProfileItem ORDER BY rowid")
            .map_err(|_| SOURCE)?;
        let mut rows = q.query([]).map_err(|_| SOURCE)?;
        while let Some(row) = rows.next().map_err(|_| SOURCE)? {
            if profiles.len() >= 10_000 {
                return Err("节点库过大".into());
            }
            profiles.push(Profile::read(row)?);
        }
    }
    let mut routing_archive = Vec::new();
    {
        let mut q = tx.prepare("SELECT Id, Remarks, IsActive, RuleSet FROM RoutingItem WHERE Enabled=1 ORDER BY Sort, rowid").map_err(|_| SOURCE)?;
        let mut rows = q.query([]).map_err(|_| SOURCE)?;
        while let Some(row) = rows.next().map_err(|_| SOURCE)? {
            let id: String = row.get(0).map_err(|_| SOURCE)?;
            let name: String = row.get(1).map_err(|_| SOURCE)?;
            let active: bool = row.get(2).map_err(|_| SOURCE)?;
            let rules: String = row.get(3).map_err(|_| SOURCE)?;
            let parsed: Vec<Value> = serde_json::from_str(&rules).map_err(|_| SOURCE)?;
            routing_archive.push(json!({"id":id,"name":name,"active":active,"rules":parsed}));
        }
    }
    let (landing_id, isp_source, isp_filter, template) = match resolve_chain(&profiles, &core) {
        Ok((landing, group)) => (
            landing.id.clone(),
            string(&group.extra["SubChildItems"])?.to_owned(),
            string(&group.extra["Filter"])?.to_owned(),
            template(dir, &core, &landing.outbound)?,
        ),
        #[cfg(target_os = "macos")]
        Err(_)
            if !profiles.iter().any(|p| matches!(p.kind, 101 | 102))
                && super::system::source().as_deref() == Some(dir) =>
        {
            split_profile(dir, &core, current, &mut profiles)?
        }
        Err(error) => return Err(error),
    };
    let mut snapshot = Snapshot {
        catalog: Value::Null,
        oc_domains: Vec::new(),
        subscriptions,
        default_node: current.to_owned(),
        isp_source,
        isp_filter,
        landing: landing_id,
        routing_archive,
        template,
        isp: Vec::new(),
        nodes: profiles
            .into_iter()
            .filter(|p| !p.outbound.is_null())
            .map(|p| Record {
                id: p.id,
                name: p.name,
                subscription: p.subscription,
                managed: p.managed,
                expected_ip: None,
                outbound: p.outbound,
            })
            .collect(),
    };
    refresh_catalog(&mut snapshot)?;
    Ok(snapshot)
}

fn protocol(outbound: &Value) -> Option<&'static str> {
    match outbound["type"].as_str()? {
        "anytls" => Some("AnyTLS"),
        "vless" => Some("VLESS"),
        "trojan" => Some("Trojan"),
        "vmess" => Some("VMess"),
        _ => None,
    }
}

pub fn refresh_catalog(snapshot: &mut Snapshot) -> Result<()> {
    let sensitive = Regex::new(r"(?i)://|@|(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9_-]{24,}").unwrap();
    let mut groups = Vec::new();
    let mut labels = BTreeMap::new();
    for sub in &snapshot.subscriptions {
        let id = string(&sub["id"])?;
        let mut name = label(
            string(&sub["name"])?,
            &format!("订阅 {}", groups.len() + 1),
            &sensitive,
        );
        if groups.contains(&name) {
            name = format!("{} ({})", name, groups.len() + 1);
        }
        if labels.insert(id, name.clone()).is_some() {
            return Err("重复的订阅 ID".into());
        }
        groups.push(name);
    }
    if snapshot.nodes.len() > 10000 || snapshot.isp_filter.is_empty() {
        return Err(GROUP.into());
    }
    let filter = RegexBuilder::new(&snapshot.isp_filter)
        .case_insensitive(true)
        .size_limit(1024 * 1024)
        .build()
        .map_err(|_| GROUP)?;
    let mut available = Vec::new();
    let mut landings = Vec::new();
    let mut paths = Vec::new();
    let mut ids = HashSet::new();
    snapshot.isp.clear();
    for record in &snapshot.nodes {
        if record.id.is_empty() || !ids.insert(&record.id) {
            return Err("节点 ID 为空或重复".into());
        }
        if record.outbound["type"] == "socks" {
            let name = label(
                &record.name,
                &format!("落地 {}", landings.len() + 1),
                &sensitive,
            );
            landings
                .push(json!({"id":record.id,"name":name,"primary":record.id==snapshot.landing}));
            continue;
        }
        let Some(protocol) = protocol(&record.outbound) else {
            if record.managed {
                return Err("暂不支持该订阅节点类型".into());
            }
            continue;
        };
        let Some(group) = labels.get(record.subscription.as_str()) else {
            continue;
        };
        let name = label(
            &record.name,
            &format!("节点 {}", available.len() + 1),
            &sensitive,
        );
        let insecure = record.outbound["tls"]["insecure"] == true;
        available.push(json!({"id":record.id,"group":group,"name":name,"protocol":protocol,"insecure":insecure}));
        if record.subscription == snapshot.isp_source && filter.is_match(&record.name) {
            snapshot.isp.push(record.id.clone());
            paths.push(json!({"id":record.id,"name":name,"insecure":insecure}));
        }
    }
    if paths.is_empty() || !landings.iter().any(|l| l["primary"] == true) {
        return Err(GROUP.into());
    }
    landings.sort_by_key(|l| l["primary"] != true);
    if !available.iter().any(|p| p["id"] == snapshot.default_node) {
        return Err("默认节点不在当前订阅中，请检查 defaultNode".into());
    }
    let (rules, apps) = routes::describe(&snapshot.template)?;
    let archives = routes::archive(&snapshot.routing_archive);
    let count: usize = snapshot
        .routing_archive
        .iter()
        .filter_map(|r| r["rules"].as_array())
        .map(Vec::len)
        .sum();
    snapshot.catalog = json!({"nodes":available,"groups":groups,"defaultNode":snapshot.default_node,
        "isp":paths,"landings":landings,"rules":rules,"archives":archives,"routes":snapshot.routing_archive.len(),"ruleCount":count,"apps":apps});
    Ok(())
}

// Replace complete groups transactionally. A removed node cannot silently take
// the ID of an unrelated server. Manual records in subscription groups survive.
pub fn replace(snapshot: &mut Snapshot, updates: Vec<(String, Vec<Node>)>) -> Result<()> {
    let mut candidate = snapshot.clone();
    let mut seen = HashSet::new();
    for (id, entries) in updates {
        if entries.is_empty()
            || !seen.insert(id.clone())
            || !candidate.subscriptions.iter().any(|s| s["id"] == id)
        {
            return Err("订阅为空、重复或不存在".into());
        }
        let mut existing = BTreeMap::new();
        for p in candidate
            .nodes
            .iter()
            .filter(|p| p.subscription == id && p.managed)
        {
            let key = (p.name.clone(), protocol(&p.outbound).ok_or(SOURCE)?);
            if existing.insert(key, p.id.clone()).is_some() {
                return Err("原订阅中存在同名同协议节点，无法安全对应".into());
            }
        }
        candidate
            .nodes
            .retain(|n| n.subscription != id || !n.managed);
        let mut names = HashSet::new();
        for node in entries {
            let key = (
                node.name.clone(),
                protocol(&node.outbound).ok_or("不支持的订阅协议")?,
            );
            if !names.insert(key.clone()) {
                return Err("订阅包含同名同协议节点，请先消除歧义".into());
            }
            let node_id = existing
                .remove(&key)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            candidate.nodes.push(Record {
                id: node_id,
                name: node.name,
                subscription: id.clone(),
                managed: true,
                expected_ip: None,
                outbound: node.outbound,
            });
        }
    }
    if !candidate
        .nodes
        .iter()
        .any(|p| p.id == candidate.default_node)
    {
        return Err("更新后默认节点消失，未替换此组".into());
    }
    refresh_catalog(&mut candidate)?;
    *snapshot = candidate;
    Ok(())
}

// On macOS the second listener can live in a separate launch agent. Rebuild
// the two hops without keeping either old loopback port as a dependency.
#[cfg(target_os = "macos")]
fn split_profile(
    dir: &Path,
    core: &Value,
    current: &str,
    profiles: &mut [Profile],
) -> Result<(String, String, String, Value)> {
    const BAD: &str = "未能还原本机 v2rayN 与独立住宅代理链，保留原配置";
    let file = dir
        .parent()
        .ok_or(BAD)?
        .join("LocalProxyRouting/iproyal.json");
    crate::bindings::check_local_file(&file)?;
    let secondary = read_json(&file)?;
    let [main] = array(&core["inbounds"])?.as_slice() else {
        return Err(BAD.into());
    };
    let [fixed] = array(&secondary["inbounds"])?.as_slice() else {
        return Err(BAD.into());
    };
    if main["type"] != "mixed"
        || fixed["type"] != "mixed"
        || fixed["listen"] != "127.0.0.1"
        || main["listen_port"] == fixed["listen_port"]
    {
        return Err(BAD.into());
    }
    let points_to = |v: &Value, listener: &Value| {
        v["type"] == "socks"
            && v["server"] == "127.0.0.1"
            && v["server_port"].as_u64().is_some()
            && v["server_port"] == listener["listen_port"]
    };
    let primary = array(&core["outbounds"])?;
    let relay = primary.iter().find(|o| points_to(o, fixed)).ok_or(BAD)?;
    let endpoints = array(&secondary["outbounds"])?;
    let hop = endpoints.iter().find(|o| points_to(o, main)).ok_or(BAD)?;
    let landing = endpoints
        .iter()
        .find(|o| {
            o["type"] == "socks"
                && o["version"] == "5"
                && o["tag"] == secondary["route"]["final"]
                && o["detour"] == hop["tag"]
                && o["server"] != "127.0.0.1"
                && o["server"].is_string()
                && o["server_port"].is_number()
        })
        .ok_or(BAD)?;
    let selected = profiles
        .iter()
        .find(|p| p.id == current && protocol(&p.outbound).is_some())
        .ok_or(BAD)?;
    if !primary.iter().any(|o| {
        o["tag"] == "proxy"
            && ["type", "server", "server_port", "password", "uuid"]
                .iter()
                .all(|k| o[*k] == selected.outbound[*k])
    }) {
        return Err("v2rayN 当前运行配置与选中节点不一致，请先核对".into());
    }
    let subscription = selected.subscription.clone();
    let record = profiles
        .iter_mut()
        .find(|p| p.kind == 4 && !p.managed && points_to(&p.outbound, fixed))
        .ok_or(BAD)?;
    let mut socks = json!({"type":"socks","version":"5"});
    for key in ["server", "server_port", "username", "password"] {
        if let Some(value) = landing.get(key) {
            socks[key] = value.clone();
        }
    }
    record.outbound = socks;
    let mut adapted = core.clone();
    let rules = adapted["route"]["rules"].as_array_mut().ok_or(BAD)?;
    let pos = rules
        .iter()
        .position(|r| r.get("outbound").is_some() && r.get("clash_mode").is_none())
        .ok_or(BAD)?;
    let mut priority = vec![json!({"ip_is_private":true,"outbound":"direct"})];
    for r in array(&secondary["route"]["rules"])? {
        if r["outbound"] == "direct" && r["domain_suffix"].is_array() {
            priority.push(json!({"domain_suffix":r["domain_suffix"],"outbound":"direct"}));
        }
    }
    priority.push(json!({"inbound":["fixed"],"outbound":relay["tag"]}));
    rules.splice(pos..pos, priority);
    // v2rayN 7.25 emits sing-box 1.14 DNS matchers. Use the 1.13 hosts
    // response predicate and the system's local resolver for direct lookups.
    let dns = &mut adapted["dns"];
    let hosts = array(&dns["servers"])?
        .iter()
        .find(|s| s["type"] == "hosts")
        .map(|s| s["tag"].clone());
    let last = json!({"server":dns["final"]});
    let dns_rules = dns["rules"].as_array_mut().ok_or(BAD)?;
    if dns_rules.last() == Some(&last) {
        dns_rules.pop();
    }
    for rule in dns_rules {
        if let Some(preferred) = rule.get("preferred_by") {
            if Some(preferred) != hosts.as_ref() || rule["server"] != *preferred {
                return Err(BAD.into());
            }
            *rule = json!({"server":preferred,"ip_accept_any":true});
        }
    }
    for server in dns["servers"].as_array_mut().ok_or(BAD)? {
        if server["type"] == "local" {
            *server = json!({"type":"local","tag":server["tag"]});
        }
    }
    let mut template = route_template(dir, &adapted, string(&relay["tag"])?, "fixed")?;
    template["splitProxy"] = json!(true);
    Ok((record.id.clone(), subscription, ".*".into(), template))
}

// Never forward arbitrary generated inbounds, services, log destinations, config
// providers or the old controller. Only reuse the active route/DNS semantics.
fn template(dir: &Path, core: &Value, landing: &Value) -> Result<Value> {
    let old = array(&core["outbounds"])?;
    let selector = old.iter().find(|o| o["type"] == "selector").ok_or(LAYOUT)?;
    let isp = string(&selector["tag"])?;
    let fixed = array(&core["inbounds"])?.get(1).ok_or(LAYOUT)?;
    let fixed_tag = string(&fixed["tag"])?;
    let socks: Vec<_> = old.iter().filter(|o| o["type"] == "socks").collect();
    if socks.is_empty()
        || socks.iter().any(|o| {
            !same_landing(o, landing)
                || !old.iter().any(|h| {
                    h["tag"] == o["detour"]
                        && matches!(h["type"].as_str(), Some("anytls" | "vless"))
                })
        })
    {
        return Err(GROUP.into());
    }
    route_template(dir, core, isp, fixed_tag)
}

fn route_template(dir: &Path, core: &Value, isp: &str, fixed_tag: &str) -> Result<Value> {
    let mut route = core["route"].clone();
    if route["final"] != "proxy"
        || route["default_domain_resolver"]["server"]
            .as_str()
            .is_none()
    {
        return Err(LAYOUT.into());
    }
    let sets = route["rule_set"].as_array_mut().ok_or(LAYOUT)?;
    for s in sets {
        let tag = string(&s["tag"])?;
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || s["type"] != "local"
            || s["format"] != "binary"
        {
            return Err(LAYOUT.into());
        }
        let file = dir.join("bin/srss").join(format!("{tag}.srs"));
        if !file.is_file() {
            return Err("缺少本地 SRS 规则库，请在 v2rayN 中更新规则资源后重试".into());
        }
        *s = json!({"type":"local","format":"binary","tag":tag,"path":file});
    }
    let rules = route["rules"].as_array_mut().ok_or(LAYOUT)?;
    rules.retain(|r| r.get("clash_mode").is_none());
    for r in &mut *rules {
        if r["outbound"] == isp {
            r["outbound"] = json!("isp");
        } else if r.get("outbound").is_some()
            && !matches!(r["outbound"].as_str(), Some("proxy" | "direct"))
        {
            return Err(LAYOUT.into());
        }
        if let Some(inbound) = r.get("inbound") {
            if inbound != &json!([fixed_tag]) || r["outbound"] != "isp" {
                return Err(LAYOUT.into());
            }
            r["inbound"] = json!(["fixed"]);
        }
    }
    if !rules.iter().any(|r| r["inbound"] == json!(["fixed"]))
        || !rules
            .iter()
            .any(|r| r["outbound"] == "isp" && r.get("domain_suffix").is_some())
    {
        return Err(LAYOUT.into());
    }
    let mut dns = core["dns"].clone();
    for s in array(&dns["servers"])? {
        if !(matches!(s["type"].as_str(), Some("udp" | "https" | "hosts"))
            || (cfg!(target_os = "macos") && s["type"] == "local"))
            || (s["type"] == "hosts" && s.get("path").is_some())
            || s.get("tls").is_some()
            || s.get("headers").is_some()
            || (s.get("detour").is_some() && s["detour"] != "proxy")
        {
            return Err(LAYOUT.into());
        }
    }
    dns["rules"]
        .as_array_mut()
        .ok_or(LAYOUT)?
        .retain(|r| r.get("clash_mode").is_none());
    Ok(json!({
        "route": {"default_domain_resolver":route["default_domain_resolver"],"rules":route["rules"],
            "rule_set":route["rule_set"],"final":"proxy"},
        "dns":{"servers":dns["servers"],"rules":dns["rules"],"final":dns["final"],
            "independent_cache":dns["independent_cache"]==true}
    }))
}

fn action(target: &str) -> Result<Value> {
    match target {
        "normal" => Ok(json!({"outbound":"proxy"})),
        "isp" => Ok(json!({"outbound":"isp"})),
        "direct" => Ok(json!({"outbound":"direct"})),
        "block" => Ok(json!({"action":"reject"})),
        _ => Err("请选择有效的分流出口".into()),
    }
}
#[cfg(windows)]
pub(super) const BROWSERS: &str =
    r"(?i)(^|\\)(chrome|msedge|firefox|brave|vivaldi|opera|arc|zen|waterfox|chromium)\.exe$";

#[cfg(target_os = "macos")]
pub(super) const BROWSERS: &str = r"(?i)(^|/)(Google Chrome|Microsoft Edge|Firefox|Brave Browser|Vivaldi|Opera|Arc|Zen|Waterfox|Chromium|Safari)\.app/Contents/|(^|/)com\.apple\.WebKit\.Networking$";

#[cfg(target_os = "macos")]
pub(super) fn pattern(path: &str) -> Result<String> {
    let raw = path.trim().trim_end_matches('/');
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(char::is_control)
        || raw.contains('\\')
        || raw.ends_with(".exe")
        || raw.split('/').any(|s| matches!(s, "." | ".."))
        || (raw.contains('/') && !raw.starts_with('/'))
    {
        return Err("请填写 macOS 进程名、.app 或完整绝对路径".into());
    }
    let prefix = if raw.starts_with('/') { "^" } else { "(^|/)" };
    if let Some(stem) = raw.strip_suffix('*') {
        if stem.is_empty() || stem.contains('*') || stem == "/" {
            return Err("请填写具体的进程名或路径前缀".into());
        }
        return Ok(format!("(?i){prefix}{}[^/]*$", regex::escape(stem)));
    }
    if raw.contains('*') {
        return Err("通配符只支持放在进程名或路径末尾".into());
    }
    let suffix = if raw.ends_with(".app") {
        "/Contents/.*$"
    } else {
        "$"
    };
    Ok(format!("(?i){prefix}{}{suffix}", regex::escape(raw)))
}

#[cfg(windows)]
pub(super) fn pattern(path: &str) -> Result<String> {
    let raw = path.trim().replace('/', "\\");
    let invalid = || "应用规则需要 exe 文件名或完整 Windows 路径".to_owned();
    if raw.len() > 2048
        || raw.chars().any(|c| c.is_control() || "*?\"<>|".contains(c))
        || !raw.to_ascii_lowercase().ends_with(".exe")
        || raw.len() <= 4
    {
        return Err(invalid());
    }
    if raw.contains('\\') {
        if !raw.as_bytes()[0].is_ascii_alphabetic()
            || !raw[1..].starts_with(":\\")
            || raw[2..].contains(':')
            || raw.split('\\').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(invalid());
        }
        Ok(format!("(?i)^{}$", regex::escape(&raw)))
    } else {
        if raw.contains(':') {
            return Err(invalid());
        }
        Ok(format!(r"(?i)(^|\\){}$", regex::escape(&raw)))
    }
}

pub(super) fn suffix(value: &str) -> Result<String> {
    let domain = value
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.len() > 253
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return Err("请填写域名或 HTTP(S) 网址，例如 example.com".into());
    }
    Ok(domain)
}

pub(super) fn ip_range(raw: &str) -> Result<String> {
    use std::net::IpAddr;
    const BAD: &str = "请填写 IPv4、IPv6 地址或有效的 CIDR 网段";
    let (addr, bits) = match raw.split_once('/') {
        Some((addr, n)) => (addr, Some(n.parse::<u8>().map_err(|_| BAD)?)),
        None => (raw, None),
    };
    let ip = addr.parse::<IpAddr>().map_err(|_| BAD)?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n = bits.unwrap_or(max);
    if n > max {
        return Err(BAD.into());
    }
    Ok(format!("{ip}/{n}"))
}

// Run before persisting a plan, including its disabled rules. A pasted URL
// identifies a host, never a path, cookie, query or fragment.
pub fn normalize_domains(plan: &mut Plan) -> Result<()> {
    if plan.domains.len() > 2048 {
        return Err("自定义规则过多".into());
    }
    let mut seen = HashSet::new();
    for rule in &mut plan.domains {
        let raw = rule.suffix.trim();
        if raw.len() > 8192 || raw.chars().any(char::is_control) {
            return Err("规则值过长或含有控制字符".into());
        }
        let mut value = raw.to_owned();
        if raw.contains("://") {
            let url = tauri::Url::parse(raw).map_err(|_| "无法识别网址")?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err("请填写不含账号信息的 HTTP(S) 网址".into());
            }
            value = url
                .host_str()
                .ok_or("网址缺少主机名")?
                .trim_matches(['[', ']'])
                .to_owned();
            if value.parse::<std::net::IpAddr>().is_ok() {
                rule.kind = "ip".into();
            } else if rule.kind == "regex" {
                value = format!("^{}$", regex::escape(&value));
            }
        }
        if !rule.enabled {
            rule.suffix = value;
            continue;
        }
        if value.is_empty() {
            return Err("请补充已启用规则的匹配条件".into());
        }
        rule.suffix = match rule.kind.as_str() {
            "suffix" | "full" => suffix(&value)?,
            "keyword"
                if value.len() <= 253
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) =>
            {
                value.to_ascii_lowercase()
            }
            "keyword" => return Err("关键词只允许字母、数字、点、下划线和短横线".into()),
            "ip" => ip_range(&value)?,
            "regex" => {
                if value.len() > 1024 {
                    return Err("域名正则表达式过长".into());
                }
                RegexBuilder::new(&value)
                    .size_limit(1024 * 1024)
                    .build()
                    .map_err(|_| "无法识别域名正则表达式")?;
                value
            }
            _ => return Err("不支持的匹配方式".into()),
        };
        action(&rule.target)?;
        if !seen.insert((rule.kind.clone(), rule.suffix.clone())) {
            return Err("重复的已启用分流条件".into());
        }
    }
    Ok(())
}

fn normal_rules(
    plan: &Plan,
    direct_dns: &Value,
    remote_dns: &Value,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut routes = Vec::new();
    let mut dns = Vec::new();
    match plan.route_mode.as_str() {
        "global" => {
            routes.push(json!({"inbound":["normal"],"outbound":"proxy"}));
            dns.push(json!({"inbound":["normal"],"server":remote_dns}));
        }
        "direct" => {} // Short-circuit the normal inbound before sniff / hijack-dns.
        "rule" => {
            for domain in plan.domains.iter().filter(|d| d.enabled) {
                let field = match domain.kind.as_str() {
                    "full" => "domain",
                    "suffix" => "domain_suffix",
                    "keyword" => "domain_keyword",
                    "regex" => "domain_regex",
                    "ip" => "ip_cidr",
                    _ => return Err("不支持的匹配方式".into()),
                };
                let mut route = action(&domain.target)?;
                // Keep office exceptions ahead of application rules when the
                // same app reaches the VPN through an explicit proxy or TUN.
                let inlets = if cfg!(target_os = "macos") && plan.tun && domain.target == "direct" {
                    json!(["normal", "app-tun"])
                } else {
                    json!(["normal"])
                };
                route["inbound"] = inlets.clone();
                route[field] = json!([domain.suffix]);
                if plan.tun {
                    let mut browser = route.clone();
                    browser["inbound"] = json!(["app-tun", "wininet"]);
                    browser["process_path_regex"] = json!([BROWSERS]);
                    routes.push(browser);
                }
                routes.push(route);
                // An IP range is a destination predicate, not a DNS response
                // filter. Adding it to the resolver could trigger extra queries.
                if field == "ip_cidr" {
                    continue;
                }
                let mut resolver = match domain.target.as_str() {
                    "block" => json!({"action":"reject"}),
                    "direct" => json!({"server":direct_dns}),
                    _ => json!({"server":remote_dns}),
                };
                resolver["inbound"] = inlets;
                resolver[field] = json!([domain.suffix]);
                dns.push(resolver);
            }
        }
        _ => return Err("请选用规则、全局或直连模式".into()),
    }
    Ok((routes, dns))
}

// ISP is always a group of complete chains. A broken/empty selection must never
// become the normal outbound, or a direct SOCKS connection without a detour.
fn outbounds(snapshot: &Snapshot, plan: &Plan) -> Result<Vec<Value>> {
    let id = if plan.node.is_empty() {
        string(&snapshot.catalog["defaultNode"])?
    } else {
        &plan.node
    };
    let records: BTreeMap<_, _> = snapshot
        .nodes
        .iter()
        .map(|r| (r.id.as_str(), &r.outbound))
        .collect();
    let mut proxy = records
        .get(id)
        .copied()
        .filter(|o| protocol(o).is_some())
        .ok_or("所选机场节点已不存在，请重新选择")?
        .clone();
    proxy["tag"] = json!("proxy");
    let mut out = vec![proxy, json!({"tag":"direct","type":"direct"})];
    let mut paths = Vec::new();
    for (i, item) in snapshot.isp.iter().enumerate() {
        if !plan.isp.is_empty() && &plan.isp != item {
            continue;
        }
        let mut hop = records.get(item.as_str()).copied().ok_or(GROUP)?.clone();
        let mut endpoint = records
            .get(snapshot.landing.as_str())
            .copied()
            .ok_or(GROUP)?
            .clone();
        let tag = format!("isp-path-{i}");
        hop["tag"] = json!(format!("hop-{i}"));
        endpoint["tag"] = json!(tag);
        endpoint["detour"] = hop["tag"].clone();
        paths.push(tag);
        out.extend([hop, endpoint]);
    }
    if paths.is_empty() {
        return Err("所选 ISP 前置线路已不存在，请重新选择".into());
    }
    let kind = if plan.isp.is_empty() {
        "urltest"
    } else {
        "selector"
    };
    out.push(json!({"type":kind,"tag":pool::ISP_CHAIN,"outbounds":paths,"interrupt_exist_connections":false}));
    out.push(pool::isp_selector(plan.isp_bypass));
    Ok(out)
}

pub(super) fn direct_resolver(config: &Value) -> Option<&Value> {
    config["dns"]["servers"].as_array()?.iter().find(|s| {
        s.get("detour").is_none()
            && s["tag"].is_string()
            && (s["type"] == "https"
                || (cfg!(target_os = "macos")
                    && s["type"] == "local"
                    && s["tag"] == config["route"]["default_domain_resolver"]["server"]))
    })
}

pub fn compile(snapshot: &Snapshot, plan: &Plan) -> Result<Value> {
    compile_with(snapshot, plan, None)
}

pub(super) fn compile_with(
    snapshot: &Snapshot,
    plan: &Plan,
    mut live: Option<&mut live::Sets>,
) -> Result<Value> {
    if plan.port == plan.isp_port || plan.port == 0 || plan.isp_port == 0 {
        return Err("请指定两个不同的有效端口".into());
    }
    if plan.apps.len() > 256 || plan.domains.len() > 2048 {
        return Err("自定义规则过多".into());
    }
    let mut normalized = plan.clone();
    normalize_domains(&mut normalized)?;
    let plan = &normalized;
    let mut out = if live.is_some() {
        pool::Pool::new(snapshot)?.compile(plan)?
    } else {
        outbounds(snapshot, plan)?
    };
    let mut config = json!({"dns":snapshot.template["dns"],"route":snapshot.template["route"]});
    config["log"] = json!({"level":"warn"});
    config["inbounds"] = json!([
        {"type":"mixed","tag":"normal","listen":"127.0.0.1","listen_port":plan.port},
        {"type":"mixed","tag":"fixed","listen":"127.0.0.1","listen_port":plan.isp_port}
    ]);
    let mut rules = Vec::new();
    if live.is_some() || plan.route_mode == "direct" {
        // Only the ordinary mixed inlet bypasses sniff, DNS hijacking and
        // UDP rejection. Its direct dialer must not inherit proxy DoH.
        config["dns"]["independent_cache"] = json!(true);
        config["dns"]["servers"]
            .as_array_mut()
            .ok_or(LAYOUT)?
            .push(json!({"type":"local","tag":"normal-local"}));
        out.push(json!({"type":"direct","tag":"normal-direct","domain_resolver":{"server":"normal-local"}}));
        let mut direct = json!({"inbound":["normal"],"outbound":"normal-direct"});
        if live.is_some() {
            direct["rule_set"] = json!([live::DIRECT]);
        }
        rules.push(direct);
    }
    let direct_dns = direct_resolver(&config).ok_or(LAYOUT)?["tag"].clone();
    let (mut custom, dns_custom) = match live.as_deref_mut() {
        Some(sets) => sets.priority(plan, &direct_dns, &config["dns"]["final"])?,
        _ => normal_rules(plan, &direct_dns, &config["dns"]["final"])?,
    };
    // Anchor user exceptions before changing imported groups. Editing or
    // disabling every ISP suffix must not move user DNS behind the old list.
    let dns_rules = config["dns"]["rules"].as_array_mut().ok_or(LAYOUT)?;
    let pos = dns_rules
        .iter()
        .position(|r| r.get("domain_suffix").is_some() && r["server"] != direct_dns)
        .unwrap_or(dns_rules.len());
    dns_rules.splice(pos..pos, dns_custom);
    routes::apply(&mut config, plan, live.as_deref_mut())?;
    let mut matches = Vec::new();
    let mut unique = HashSet::new();
    for app in plan.apps.iter().filter(|a| a.enabled) {
        let pat = pattern(&app.path)?;
        if !unique.insert(pat.to_lowercase()) {
            return Err("重复的应用规则".into());
        }
        let mut rule = action(&app.target)?;
        rule["process_path_regex"] = json!([pat]);
        if live.is_none() {
            matches.push(pat);
            custom.push(rule);
        }
    }
    if let Some(sets) = live.as_deref_mut() {
        custom.extend(sets.apps(plan)?);
    }
    if plan.tun {
        // Bypass BEFORE sniff/hijack/UDP 443 policies. A non-selected program
        // should not inherit the VPN user's public proxy or DNS rules.
        matches.push(BROWSERS.to_owned());
        // Managed live sessions already guard both Windows inlets before sniffing.
        if live.is_none() {
            rules.push(json!({"type":"logical","mode":"and","rules":[
                {"inbound":["app-tun"]},{"process_path_regex":matches,"invert":true}
            ],"outbound":"direct"}));
        }
        // Browsers continue into the imported domestic / overseas rules.
        custom.push(json!({"type":"logical","mode":"and","rules":[
            {"inbound":["app-tun"]},{"process_path_regex":[BROWSERS],"invert":true}
        ],"outbound":"direct"}));
    }
    let mut inserted = false;
    for rule in array(&config["route"]["rules"])? {
        if rule.get("process_path").is_some() {
            continue;
        }
        rules.push(rule.clone());
        if rule["inbound"] == json!(["fixed"]) {
            rules.append(&mut custom);
            inserted = true;
        }
    }
    if !inserted {
        return Err(LAYOUT.into());
    }
    config["route"]["rules"] = json!(rules);
    if !plan.apps.is_empty() {
        config["route"]["find_process"] = json!(true);
    }
    let dns_rules = config["dns"]["rules"].as_array_mut().ok_or(LAYOUT)?;
    let mut servers: Vec<_> = out
        .iter()
        .filter_map(|o| o["server"].as_str())
        .filter(|s| s.parse::<std::net::IpAddr>().is_err())
        .collect();
    servers.sort_unstable();
    servers.dedup();
    if !servers.is_empty() {
        // Prevent a new node's own hostname from going to the DoH server
        // reached through that same node. Hosts entries retain priority.
        let pos = dns_rules
            .iter()
            .position(|r| r["ip_accept_any"] != true)
            .unwrap_or(0);
        dns_rules.insert(pos, json!({"domain":servers,"server":direct_dns}));
    }
    if live.is_some() || plan.route_mode == "direct" {
        let mut local = json!({"inbound":["normal"],"server":"normal-local"});
        if live.is_some() {
            local["rule_set"] = json!([live::DIRECT]);
        }
        dns_rules.insert(0, local);
    }
    config["outbounds"] = Value::Array(out);
    Ok(config)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{AppRule, DomainRule};
    use super::*;

    pub(crate) fn profile() -> Snapshot {
        let mut data: Snapshot = serde_json::from_value(json!({
            "subscriptions":[{"id":"a","name":"Test","url":"https://example.invalid/private-source"}],
            "defaultNode":"one","ispSource":"a","ispFilter":"^route","landing":"fixed-id",
            "nodes":[
                {"id":"one","name":"Route A","managed":true,"subscription":"a",
                 "outbound":{"type":"anytls","server":"one.invalid","password":"dummy-private","tls":{"insecure":true}}},
                {"id":"two","name":"Route B","managed":true,"subscription":"a",
                 "outbound":{"type":"vless","server":"two.invalid"}},
                {"id":"fixed-id","name":"Private ISP","managed":false,"subscription":"a",
                 "outbound":{"type":"socks","server":"192.0.2.1","username":"dummy-user"}}
            ],
            "routingArchive":[{"rules":[{}]}],
            "template":{
                "route":{"rules":[
                    {"action":"sniff"},{"action":"hijack-dns","port":[53]},
                    {"network":["udp"],"port":[443],"action":"reject"},
                    {"ip_is_private":true,"outbound":"direct"},
                    {"inbound":["fixed"],"outbound":"isp"},
                    {"process_path":["C:\\App\\test.exe"],"outbound":"isp"},
                    {"domain_suffix":["old.invalid"],"outbound":"isp"}
                ],"final":"proxy"},
                "dns":{"servers":[{"type":"https","tag":"local"}],
                    "rules":[{"domain_suffix":["old.invalid"],"server":"remote"}],"final":"remote"}
            }
        })).unwrap();
        refresh_catalog(&mut data).unwrap();
        data
    }

    #[test]
    fn landing_edits_keep_one_selected_endpoint_and_never_export_auth() {
        let mut s = profile();
        let active = compile(&s, &Plan::default()).unwrap();
        let input = json!({"name":"Second","server":"192.0.2.9","port":1080,
            "username":"dummy-new","password":"test-only","clearAuth":false,"id":""});
        s.change_landing("saveLanding", input.clone(), None)
            .unwrap();
        assert_eq!(s.landing, "fixed-id");
        assert!(s
            .change_landing("saveLanding", input.clone(), None)
            .is_err());
        let mut edit = input;
        let id = s.nodes.last().unwrap().id.clone();
        edit["id"] = json!(id);
        edit["username"] = json!("");
        edit["password"] = json!("");
        edit["name"] = json!("Alternate");
        s.change_landing("saveLanding", edit.clone(), None).unwrap();
        assert_eq!(s.nodes.last().unwrap().outbound["password"], "test-only");
        edit["server"] = json!("192.0.2.8");
        assert!(s.change_landing("saveLanding", edit.clone(), None).is_err());
        s.change_landing("useLanding", json!({"id":id}), Some(&active))
            .unwrap();
        let list = s.landing_list(Some((&active, Some("192.0.2.1".parse().unwrap()))));
        let rows = list["entries"].as_array().unwrap();
        assert_eq!(rows.iter().filter(|n| n["primary"] == true).count(), 1);
        assert_eq!(rows[0]["live"], true);
        assert_eq!(rows[1]["primary"], true);
        assert!(!list.to_string().contains("dummy-") && !list.to_string().contains("test-only"));
        let mut saved: Snapshot = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        refresh_catalog(&mut saved).unwrap();
        let out = pool::Pool::new(&saved)
            .unwrap()
            .compile(&Plan::default())
            .unwrap();
        let socks: Vec<_> = out.iter().filter(|n| n["type"] == "socks").collect();
        assert_eq!(socks.len(), 2);
        assert!(socks
            .iter()
            .all(|n| n["server"] == "192.0.2.9" && n["detour"].is_string()));
        let next = json!({"outbounds":out});
        let previous = json!({"id":"fixed-id"});
        assert!(s
            .change_landing("deleteLanding", previous.clone(), Some(&active))
            .is_err());
        assert!(s
            .change_landing("deleteLanding", json!({"id":id}), None)
            .is_err());
        s.change_landing("deleteLanding", previous, Some(&next))
            .unwrap();
        edit["clearAuth"] = json!(true);
        s.change_landing("saveLanding", edit, None).unwrap();
        assert_eq!(s.landing_list(None)["entries"][0]["auth"], false);
        assert_eq!(s.catalog["landings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn gateways_keep_a_separate_exit_per_port_and_reject_unpinned_hosts() {
        let mut s = profile();
        let mut edit = json!({"name":"Gateway","server":"ISP.Example.org","port":10001,
            "username":"dummy-new","password":"test-only","clearAuth":false,"id":""});
        assert!(s.change_landing("saveLanding", edit.clone(), None).is_err());
        edit["expectedIp"] = json!("192.0.2.42");
        for bad in [
            "https://host.example",
            "user@host.example",
            "0.0.0.0",
            "999.1.1.1",
            "foo..example",
        ] {
            edit["server"] = json!(bad);
            assert!(s.change_landing("saveLanding", edit.clone(), None).is_err());
        }
        edit["server"] = json!("ISP.Example.org");
        s.change_landing("saveLanding", edit.clone(), None).unwrap();
        let id = s.nodes.last().unwrap().id.clone();
        edit["server"] = json!("isp.example.org.");
        assert!(s.change_landing("saveLanding", edit.clone(), None).is_err());
        edit["port"] = json!(10002);
        edit["expectedIp"] = json!("192.0.2.43");
        s.change_landing("saveLanding", edit.clone(), None).unwrap();
        s.change_landing("useLanding", json!({"id":id}), None)
            .unwrap();
        let build = |s: &Snapshot| json!({"outbounds":pool::Pool::new(s).unwrap().compile(&Plan::default()).unwrap()});
        let active = build(&s);
        let expected = s.landing_ip(&active);
        assert_eq!(expected, Some("192.0.2.42".parse().unwrap()));
        assert!(!active.to_string().contains("expectedIp"));
        let (out, _) = s.probe_paths(&["two".into()], Some(&id)).unwrap();
        assert_eq!(out[1]["server"], "isp.example.org");
        assert_eq!(out[1]["server_port"], 10001);
        assert_eq!(out[1]["detour"], "hop-0");
        edit["id"] = json!(id);
        edit["port"] = json!(10001);
        s.change_landing("saveLanding", edit, Some(&active))
            .unwrap();
        assert!(
            pool::Pool::new(&s).unwrap().missing(&active)["isp"]
                .as_array()
                .unwrap()
                .len()
                > 0
        );
        assert_eq!(
            s.landing_ip(&build(&s)),
            Some("192.0.2.43".parse().unwrap())
        );
        let list = s.landing_list(Some((&active, expected)));
        assert!(!list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["live"] == true));
        assert!(!list.to_string().contains("test-only"));
    }

    #[test]
    fn probes_pin_each_hop_and_landing_without_changing_selection() {
        let mut s = profile();
        let mut extra = s.nodes.last().unwrap().clone();
        extra.id = "second".into();
        extra.outbound["server"] = json!("192.0.2.2");
        extra.name = "192.0.2.2".into();
        s.nodes.push(extra);
        refresh_catalog(&mut s).unwrap();
        assert_eq!(s.catalog["landings"][0]["id"], "fixed-id");
        assert_eq!(s.catalog["landings"][1]["id"], "second");
        assert!(!s.catalog.to_string().contains("192.0.2."));
        let ids = ["two".to_owned(), "one".to_owned()];
        let (plain, routes) = s.probe_paths(&ids, None).unwrap();
        assert_eq!(routes, ["hop-0", "hop-1"]);
        assert_eq!(plain.len(), 2);
        assert_eq!(plain[0]["type"], "vless");
        let (paths, routes) = s.probe_paths(&ids, Some("second")).unwrap();
        assert_eq!(routes, ["path-0", "path-1"]);
        for (i, path) in paths.chunks_exact(2).enumerate() {
            assert_eq!(path[0], plain[i]);
            assert_eq!(path[1]["detour"], path[0]["tag"]);
            assert_eq!(path[1]["server"], "192.0.2.2");
        }
        let (auto, routes) = s.probe_paths(&[String::new()], Some("fixed-id")).unwrap();
        assert_eq!(routes, ["auto"]);
        assert_eq!(auto[4]["outbounds"], json!(["path-0", "path-1"]));
        assert_eq!(s.landing, "fixed-id");
        assert!(s.probe_paths(&ids, Some("one")).is_err());
        assert!(s.probe_paths(&["second".into()], None).is_err());
        assert!(s.probe_paths(&["missing".into()], Some("second")).is_err());
        assert!(s.probe_paths(&["one".into(), "one".into()], None).is_err());
        assert!(s.probe_paths(&[], None).is_err());
        assert!(s
            .probe_paths(&(0..9).map(|n| n.to_string()).collect::<Vec<_>>(), None)
            .is_err());
    }

    #[test]
    fn isp_bypass_only_redirects_the_shared_selector() {
        let source = profile();
        for hop in ["", "two"] {
            let mut plan = Plan {
                node: "two".into(),
                isp: hop.into(),
                domains: vec![domain("suffix", "pinned.invalid", "isp")],
                ..Default::default()
            };
            let build =
                |p: &Plan| compile_with(&source, p, Some(&mut live::Sets::default())).unwrap();
            let original = build(&plan);
            plan.isp_bypass = true;
            let mut bypassed = build(&plan);
            let selector = bypassed["outbounds"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|o| o["tag"] == "isp")
                .unwrap();
            assert_eq!(selector["default"], "proxy");
            selector["default"] = json!(pool::ISP_CHAIN);
            assert!(bypassed == original);
            plan.isp_bypass = false;
            assert!(build(&plan) == original);
        }
    }

    #[test]
    fn preloaded_transport_identity_and_tls_consent_follow_the_selection() {
        let mut source = profile();
        let mut plan = Plan {
            node: "two".into(),
            isp: "two".into(),
            ..Default::default()
        };
        let config = |data: &Snapshot, plan: &Plan| json!({"outbounds":pool::Pool::new(data).unwrap().compile(plan).unwrap()});
        let active = config(&source, &plan);
        assert!(!pool::unsafe_tls(&active));
        plan.node.clear();
        assert!(pool::unsafe_tls(&config(&source, &plan)));
        plan.node = "two".into();
        plan.isp.clear();
        assert!(pool::unsafe_tls(&config(&source, &plan)));
        source.nodes.reverse();
        assert_eq!(
            pool::Pool::new(&source).unwrap().missing(&active),
            json!({"node":[],"isp":[]})
        );
        source
            .nodes
            .iter_mut()
            .find(|n| n.id == "one")
            .unwrap()
            .outbound["server"] = json!("changed.invalid");
        let missing = pool::Pool::new(&source).unwrap().missing(&active);
        assert_eq!(missing, json!({"node":["","one"],"isp":["","one"]}));
        plan.node = "missing".into();
        assert!(pool::Pool::new(&source).unwrap().compile(&plan).is_err());
    }

    #[test]
    fn live_switches_keep_the_same_route_and_dns_layout() {
        let mut s = profile();
        s.template["route"]["rule_set"] = json!([]);
        let mut plan = Plan::default();
        materialize(&s, &mut plan).unwrap();
        plan.domains = vec![
            domain("suffix", "keep.invalid", "normal"),
            domain("full", "disable.invalid", "isp"),
            domain("ip", "192.0.2.1/32", "direct"),
        ];
        plan.apps.push(
            serde_json::from_value(json!({"path":if cfg!(windows) { "legacy-app.exe" } else { "legacy-app.app" },"target":"normal"})).unwrap(),
        );
        assert!(plan.apps[0].enabled);
        let render = |plan: &Plan| {
            let mut sets = live::Sets::default();
            let mut cfg = compile_with(&s, plan, Some(&mut sets)).unwrap();
            sets.install(&mut cfg, plan).unwrap();
            let sets = cfg["route"]["rule_set"].take();
            (cfg, sets)
        };
        let (layout, before) = render(&plan);
        for name in ["keep.invalid", "disable.invalid", "old.invalid", "legacy"] {
            assert!(before.to_string().contains(name));
        }
        plan.domains[1].enabled = false;
        plan.apps[0].enabled = false;
        plan.base_rules
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r.kind == "suffix")
            .unwrap()
            .enabled = false;
        let (updated, after) = render(&plan);
        assert_eq!(layout, updated);
        assert!(after.to_string().contains("keep.invalid"));
        for name in ["disable.invalid", "old.invalid", "legacy", "dummy-private"] {
            assert!(!after.to_string().contains(name));
        }
        for set in after.as_array().unwrap() {
            if set["tag"].as_str().unwrap().starts_with("nd-live-dns-") {
                assert!(!set.to_string().contains("ip_cidr"));
            }
        }
        plan.domains.remove(1);
        assert_eq!(render(&plan), (updated, after));
    }

    #[test]
    fn editable_rules_preserve_order_dns_and_private_guards() {
        let mut s = profile();
        let r = s.template["route"]["rules"].as_array_mut().unwrap();
        r.push(json!({"domain_keyword":["*.old.invalid","old.invalid"],"rule_set":["geosite-google"],"outbound":"proxy"}));
        let ips = json!({"ip_cidr":["192.0.2.1","192.0.2.2"],"outbound":"direct"});
        r.extend([ips.clone(), json!({"action":"resolve"}), ips]);
        let mut plan = Plan::default();
        let before = compile(&s, &plan).unwrap();
        materialize(&s, &mut plan).unwrap();
        assert!(compile(&s, &plan).unwrap() == before);
        let rows = plan.base_rules.as_mut().unwrap();
        assert_eq!(rows.iter().filter(|r| r.kind == "ip").count(), 2);
        rows.iter_mut().find(|r| r.kind == "suffix").unwrap().target = "direct".into();
        rows.iter_mut().find(|r| r.kind == "ip").unwrap().target = "isp".into();
        rows.iter_mut().find(|r| r.kind == "set").unwrap().enabled = false;
        let edited = compile(&s, &plan).unwrap();
        let r = edited["route"]["rules"].as_array().unwrap();
        assert_eq!(
            r.iter()
                .filter(|r| r["ip_cidr"] == json!(["192.0.2.1"]) && r["outbound"] == "isp")
                .count(),
            2
        );
        assert_eq!(r.iter().filter(|r| r.get("rule_set").is_some()).count(), 0);
        assert_eq!(
            r.iter()
                .filter(|r| r.get("domain_keyword").is_some())
                .count(),
            2
        );
        assert_eq!(
            edited["dns"]["rules"][1],
            json!({"server":"local","domain_suffix":["old.invalid"]})
        );
        assert_eq!(r[4]["inbound"][0], "fixed");
        assert_eq!(r[5]["outbound"], "direct");
        plan.base_rules
            .as_mut()
            .unwrap()
            .retain(|r| r.kind != "suffix" && r.value != "192.0.2.1");
        let deleted = compile(&s, &plan).unwrap();
        let remaining: Vec<_> = deleted["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r.get("ip_cidr"))
            .collect();
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|v| v[0] == "192.0.2.2"));
        // The bootstrap entry belongs to proxy hostnames, not to this suffix.
        assert_eq!(deleted["dns"]["rules"], json!([before["dns"]["rules"][0]]));
        assert!(deleted["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("domain_suffix").is_none()));
        plan.base_rules
            .as_mut()
            .unwrap()
            .retain(|r| r.kind != "fixed");
        assert!(compile(&s, &plan).is_err());
    }

    #[test]
    fn subscription_refresh_preserves_identity_and_manual_records() {
        let mut data = profile();
        for private in [
            "private-source",
            "dummy-private",
            "dummy-user",
            "one.invalid",
        ] {
            assert!(!data.catalog.to_string().contains(private));
        }
        assert!(data.catalog["nodes"][0]["insecure"] == true);
        let before = serde_json::to_vec(&data).unwrap();
        let change = |name: &str| {
            vec![(
                "a".to_owned(),
                vec![Node {
                    name: name.into(),
                    outbound: json!({"type":"anytls","server":"new.invalid"}),
                }],
            )]
        };
        assert!(replace(&mut data, change("unmatched")).is_err());
        assert_eq!(before, serde_json::to_vec(&data).unwrap());
        replace(&mut data, change("Route A")).unwrap();
        assert_eq!(data.isp, ["one"]);
        assert!(data.catalog["nodes"][0]["insecure"] == false);
        assert!(data.nodes.iter().any(|n| n.id == "fixed-id"));
        let settings = compile(&data, &Plan::default()).unwrap();
        assert_eq!(settings["outbounds"][0]["server"], "new.invalid");
    }

    #[test]
    fn manual_selection_keeps_the_socks_hop_and_rejects_a_missing_front() {
        let s = profile();
        let mut plan = Plan::default();
        let auto = compile(&s, &plan).unwrap();
        assert_eq!(auto["outbounds"][6]["type"], "urltest");
        assert_eq!(
            auto["outbounds"][6]["outbounds"],
            json!(["isp-path-0", "isp-path-1"])
        );
        plan.isp = "two".into();
        let cfg = compile(&s, &plan).unwrap();
        let out = &cfg["outbounds"];
        assert_eq!(out[2]["type"], "vless");
        assert_eq!(out[3]["type"], "socks");
        assert_eq!(out[3]["detour"], out[2]["tag"]);
        assert_eq!(out[4]["outbounds"][0], out[3]["tag"]);
        plan.isp = "removed".into();
        assert!(compile(&s, &plan).is_err());
    }

    #[test]
    fn tun_guard_precedes_dns_and_udp_and_edited_rules_replace_the_originals() {
        let s = profile();
        let plan = Plan {
            tun: true,
            apps: vec![AppRule {
                enabled: true,
                path: if cfg!(windows) {
                    "Example.exe"
                } else {
                    "Example.app"
                }
                .into(),
                target: "normal".into(),
            }],
            domains: vec![DomainRule {
                suffix: "Old.invalid".into(),
                target: "block".into(),
                enabled: true,
                kind: "suffix".into(),
            }],
            ..Plan::default()
        };
        let cfg = compile(&s, &plan).unwrap();
        let r = &cfg["route"]["rules"];
        assert_eq!(r[0]["rules"][0]["inbound"][0], "app-tun");
        assert_eq!(r[0]["rules"][1]["invert"], true);
        assert_eq!(r[0]["outbound"], "direct");
        assert_eq!(r[5]["inbound"][0], "fixed");
        assert_eq!(r[6]["action"], "reject");
        assert_eq!(r[6]["inbound"], json!(["app-tun", "wininet"]));
        assert_eq!(r[6]["process_path_regex"], json!([BROWSERS]));
        assert_eq!(r[7]["inbound"], json!(["normal"]));
        assert_eq!(r[8]["outbound"], "proxy");
        assert_eq!(r[9]["outbound"], "direct");
        assert_eq!(r[9]["rules"][0]["inbound"], json!(["app-tun"]));
        assert_eq!(r[9]["rules"][1]["process_path_regex"], json!([BROWSERS]));
        assert_eq!(r[10]["outbound"], "isp");
        assert!(!r.to_string().contains("test.exe"));
        let matcher = Regex::new(r[8]["process_path_regex"][0].as_str().unwrap()).unwrap();
        if cfg!(windows) {
            assert!(matcher.is_match(r"C:\Example\EXAMPLE.EXE"));
            assert!(!matcher.is_match(r"C:\Example\notexample.exe"));
        } else {
            assert!(matcher.is_match("/Applications/Example.app/Contents/MacOS/Example"));
            assert!(!matcher.is_match("/Applications/NotExample.app/Contents/MacOS/Example"));
        }
        assert_eq!(cfg["dns"]["rules"][1]["action"], "reject");
        assert!(pattern(r"C:\..\App.exe").is_err());
        assert!(suffix("https://example.invalid").is_err());
    }

    fn domain(kind: &str, value: &str, target: &str) -> DomainRule {
        DomainRule {
            kind: kind.into(),
            suffix: value.into(),
            target: target.into(),
            enabled: true,
        }
    }

    #[test]
    fn url_hosts_and_non_domain_rules_are_normalized_before_storage() {
        let mut plan = Plan {
            domains: vec![
                domain(
                    "full",
                    "https://APP.Example.invalid:8443/path?private=1#hidden",
                    "isp",
                ),
                domain("keyword", "CLOUD", "normal"),
                domain("ip", "192.0.2.0/24", "direct"),
                domain("regex", r"^api[0-9]+\.invalid$", "block"),
                domain("suffix", "https://[2001:db8::1]/?private=2", "isp"),
                DomainRule {
                    enabled: false,
                    ..domain("suffix", "https://off.invalid/?private=3", "isp")
                },
            ],
            ..Plan::default()
        };
        normalize_domains(&mut plan).unwrap();
        assert_eq!(plan.domains[0].suffix, "app.example.invalid");
        assert_eq!(plan.domains[4].kind, "ip");
        assert_eq!(plan.domains[4].suffix, "2001:db8::1/128");
        assert!(!serde_json::to_string(&plan).unwrap().contains("private="));
        let cfg = compile(&profile(), &plan).unwrap();
        let routes = &cfg["route"]["rules"];
        assert_eq!(routes[5]["domain"][0], "app.example.invalid");
        assert_eq!(routes[5]["outbound"], "isp");
        assert_eq!(routes[6]["domain_keyword"][0], "cloud");
        assert_eq!(routes[7]["ip_cidr"][0], "192.0.2.0/24");
        assert_eq!(routes[8]["domain_regex"][0], r"^api[0-9]+\.invalid$");
        assert_eq!(routes[9]["ip_cidr"][0], "2001:db8::1/128");
        assert!(!cfg.to_string().contains("off.invalid"));
        let dns = &cfg["dns"]["rules"];
        assert_eq!(dns[1]["server"], "remote");
        assert_eq!(dns[1]["inbound"], json!(["normal"]));
        assert_eq!(dns[3]["action"], "reject");
        assert!(!dns.to_string().contains("ip_cidr"));
    }

    #[test]
    fn global_and_direct_take_precedence_only_on_the_normal_inlet() {
        let mut plan = Plan {
            route_mode: "global".into(),
            tun: true,
            apps: vec![AppRule {
                enabled: true,
                path: if cfg!(windows) {
                    "Editor.exe"
                } else {
                    "Editor.app"
                }
                .into(),
                target: "isp".into(),
            }],
            domains: vec![domain("suffix", "blocked.invalid", "block")],
            ..Plan::default()
        };
        let cfg = compile(&profile(), &plan).unwrap();
        assert!(!cfg.to_string().contains("blocked.invalid"));
        let rules = &cfg["route"]["rules"];
        assert_eq!(rules[4]["ip_is_private"], true);
        assert_eq!(rules[5]["inbound"], json!(["fixed"]));
        assert_eq!(rules[6], json!({"inbound":["normal"],"outbound":"proxy"}));
        assert_eq!(rules[7]["outbound"], "isp");
        assert!(rules[7].get("process_path_regex").is_some());
        assert_eq!(
            cfg["dns"]["rules"][1],
            json!({"inbound":["normal"],"server":"remote"})
        );
        plan.route_mode = "direct".into();
        let cfg = compile(&profile(), &plan).unwrap();
        assert!(!cfg.to_string().contains("blocked.invalid"));
        let rules = &cfg["route"]["rules"];
        assert_eq!(
            rules[0],
            json!({"inbound":["normal"],"outbound":"normal-direct"})
        );
        assert_eq!(rules[6]["inbound"], json!(["fixed"]));
        assert_eq!(rules[7]["outbound"], "isp");
        assert!(rules[7].get("process_path_regex").is_some());
        let dialer = cfg["outbounds"].as_array().unwrap().last().unwrap();
        assert_eq!(dialer["domain_resolver"]["server"], "normal-local");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "local");
        assert_eq!(cfg["dns"]["independent_cache"], true);
        assert_eq!(
            cfg["dns"]["rules"][0],
            json!({"inbound":["normal"],"server":"normal-local"})
        );
    }

    #[test]
    fn invalid_patterns_and_conflicting_hosts_are_rejected() {
        for (kind, value) in [
            ("ip", "192.0.2.1/33"),
            ("ip", "::1/129"),
            ("full", "https://name:pass@example.invalid/"),
            ("regex", "(?=test)"),
            ("keyword", "?token=x"),
            ("suffix", ""),
            ("unknown", "x"),
        ] {
            let mut plan = Plan {
                domains: vec![domain(kind, value, "isp")],
                ..Plan::default()
            };
            assert!(normalize_domains(&mut plan).is_err());
        }
        let mut plan = Plan {
            domains: vec![
                domain("full", "ExAmple.invalid", "normal"),
                domain("full", "https://example.invalid/a", "isp"),
            ],
            ..Plan::default()
        };
        assert!(normalize_domains(&mut plan).is_err());
        plan.domains[1].enabled = false;
        assert!(normalize_domains(&mut plan).is_ok());
    }
}
