//! Local diagnostics. The only operations reachable from this listener are
//! explicit read models. Never forward caller-supplied Tauri methods or paths.
use crate::{codex, network::NetworkSampler, oc, singbox};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Manager};
use uuid::Uuid;

pub(crate) struct Availability(pub bool);
const FILE: &str = "netdock-api.json";
const TOPICS: &[&str] = &[
    "status",
    "network",
    "topology",
    "connections",
    "stats",
    "apps",
    "sites",
    "singbox",
    "rules",
    "nodes",
    "subscriptions",
    "landings",
    "openconnect",
    "events",
    "codex",
    "all",
];
const USAGE:&str="netdock cli <topic> [--days 1..30] [--channel proxy|isp|direct|oc|unknown|unattributed] [--limit N] [--offline] [--json]";
const OFFLINE:&str="无法连接本机 NetDock。请从托盘退出旧版，打开新版后重试。已保存的规则和统计可加 --offline 查询。";
const BAD: &str = "无效的只读查询。使用 netdock cli help 查看用法。";
const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BODY: u64 = 64 * 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    token: String,
}
#[derive(Default)]
struct Service {
    interfaces: Mutex<NetworkSampler>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn data_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(OFFLINE)?);
    #[cfg(target_os = "macos")]
    let root =
        PathBuf::from(std::env::var_os("HOME").ok_or(OFFLINE)?).join("Library/Application Support");
    if !root.is_absolute() {
        return Err(OFFLINE);
    }
    Ok(root.join("app.netdock.desktop"))
}

struct Query<'a> {
    topic: &'a str,
    days: u8,
    channel: &'a str,
    limit: Option<usize>,
}
impl<'a> Query<'a> {
    fn parse(path: &'a str) -> Result<Self> {
        let (topic, params) = path.split_once('?').unwrap_or((path, ""));
        let topic = topic.strip_prefix("/v1/").ok_or(BAD)?;
        if !TOPICS.contains(&topic) {
            return Err(BAD);
        }
        let mut query = Self {
            topic,
            days: 1,
            channel: "all",
            limit: None,
        };
        for param in params.split('&').filter(|p| !p.is_empty()) {
            let (name, val) = param.split_once('=').ok_or(BAD)?;
            match name {
                "days" if matches!(topic, "stats" | "sites" | "apps" | "all") => {
                    query.days = val
                        .parse()
                        .ok()
                        .filter(|n| (1..=30).contains(n))
                        .ok_or(BAD)?;
                }
                "channel"
                    if matches!(
                        topic,
                        "stats" | "sites" | "apps" | "connections" | "topology"
                    ) && matches!(
                        val,
                        "all" | "proxy" | "isp" | "direct" | "oc" | "unknown" | "unattributed"
                    ) =>
                {
                    query.channel = val
                }
                "limit"
                    if matches!(
                        topic,
                        "stats" | "sites" | "apps" | "connections" | "topology"
                    ) =>
                {
                    query.limit = Some(
                        val.parse()
                            .ok()
                            .filter(|n| (1..=100000).contains(n))
                            .ok_or(BAD)?,
                    );
                }
                _ => return Err(BAD),
            }
        }
        Ok(query)
    }
}

fn connections(app: &AppHandle, q: &Query) -> Result<Value> {
    let mut snap = singbox::handle(app, "topology", None, None).map_err(|_| "托管连接暂不可用")?;
    let flows = snap["flows"].as_array_mut().ok_or(BAD)?;
    flows.retain(|f| q.channel == "all" || f["channel"] == q.channel);
    flows.sort_by_key(|f| {
        std::cmp::Reverse(
            f["up"]
                .as_u64()
                .unwrap_or(0)
                .saturating_add(f["down"].as_u64().unwrap_or(0)),
        )
    });
    let count = flows.len();
    if let Some(n) = q.limit {
        flows.truncate(n)
    }
    snap["count"] = json!(count);
    Ok(snap)
}

fn vpn(app: &AppHandle) -> Result<Value> {
    let mut value = serde_json::to_value(oc::report(&app.state::<oc::Controller>(), false)?)
        .map_err(|_| BAD)?;
    value.as_object_mut().ok_or(BAD)?.remove("session");
    value["instance"] = json!(oc::instance());
    if let Ok(summary) = app.state::<oc::Controller>().profile_summary.lock() {
        value["profile"] = summary.clone();
    }
    Ok(value)
}

fn events(app: &AppHandle) -> Result<Value> {
    let mut rows = app
        .state::<crate::Events>()
        .0
        .lock()
        .map_err(|_| BAD)?
        .clone();
    let report = oc::report(&app.state::<oc::Controller>(), false)?;
    for item in report.entries {
        let mut row = json!(item);
        row["source"] = json!("OpenConnect");
        rows.push(row);
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r["time"].as_u64().unwrap_or_default()));
    Ok(Value::Array(rows))
}

fn select_box(mut data: Value, topic: &str) -> Value {
    match topic {
        "rules" => {
            json!({"saved":data["plan"],"active":data["active"],"imported":data["catalog"]["rules"],
            "archives":data["catalog"]["archives"],"final":data["final"]})
        }
        "nodes" => json!({"nodes":data["catalog"]["nodes"],"groups":data["catalog"]["groups"],
            "isp":data["catalog"]["isp"],"defaultNode":data["catalog"]["defaultNode"],
            "selected":data["plan"]["node"],"selectedIsp":data["plan"]["isp"],
            "active":data["active"]["node"],"activeIsp":data["active"]["isp"],"missing":data["missing"]}),
        "subscriptions" | "landings" => data[topic].take(),
        "status" => {
            if let Some(o) = data.as_object_mut() {
                o.retain(|k, _| {
                    matches!(
                        k.as_str(),
                        "running"
                            | "starting"
                            | "startupError"
                            | "autoConnect"
                            | "needsRestart"
                            | "version"
                            | "ipv6"
                            | "google"
                            | "wininet"
                            | "portsBusy"
                            | "configured"
                            | "final"
                    )
                });
            }
            data
        }
        _ => data,
    }
}

fn query(service: &Service, app: Option<&AppHandle>, root: &Path, q: &Query) -> Result<Value> {
    let topic = q.topic;
    let info = || singbox::inspect(app, &root.join("singbox")).map_err(|_| "无法读取分流方案");
    let usage = || {
        let mut v = singbox::usage::read(root, q.days, q.channel, topic, q.limit)?;
        if let Some(app) = app {
            v["collector"] = singbox::usage_status(app);
        }
        Ok(v)
    };
    let common = json!({"apiVersion":1,"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
        "sampledAt":now(),"online":app.is_some(),"topics":TOPICS});
    match topic {
        "status" | "all" => {
            let mut value = common;
            value["singbox"] = match info() {
                Ok(data) => select_box(data, topic),
                Err(e) => json!({"error":e}),
            };
            if let Some(app) = app {
                value["collector"] = singbox::usage_status(app);
                value["openconnect"] = vpn(app).unwrap_or_else(|e| json!({"error":e}));
                value["codex"] = account(app);
                if topic == "all" {
                    value["topology"] = connections(app, q).unwrap_or_else(|e| json!({"error":e}));
                    value["events"] = events(app).unwrap_or_else(|e| json!({"error":e}));
                    value["network"] = interfaces(service).unwrap_or_else(|e| json!({"error":e}));
                }
            }
            if topic == "all" {
                value["stats"] = usage().unwrap_or_else(|e| json!({"error":e}));
            }
            Ok(value)
        }
        "network" => interfaces(service),
        "topology" | "connections" => connections(app.ok_or(OFFLINE)?, q),
        "openconnect" => vpn(app.ok_or(OFFLINE)?),
        "events" => events(app.ok_or(OFFLINE)?),
        "codex" => Ok(account(app.ok_or(OFFLINE)?)),
        "stats" | "apps" | "sites" => usage(),
        "singbox" | "rules" | "nodes" | "subscriptions" | "landings" => {
            Ok(select_box(info()?, topic))
        }
        _ => Err(BAD),
    }
}
fn account(app: &AppHandle) -> Value {
    match codex::handle(app, "view") {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut() {
                obj.retain(|k, _| {
                    matches!(
                        k.as_str(),
                        "mode"
                            | "backup"
                            | "running"
                            | "busy"
                            | "phase"
                            | "verified"
                            | "readOnly"
                            | "cli"
                            | "browser"
                            | "ispBypass"
                            | "network"
                            | "tools"
                            | "proxy"
                            | "company"
                            | "isp"
                            | "cancellable"
                    )
                })
            }
            v
        }
        Err(_) => json!({"available":false}),
    }
}
fn interfaces(service: &Service) -> Result<Value> {
    let mut sampler = service.interfaces.lock().map_err(|_| "网络接口忙")?;
    Ok(json!(sampler.snapshot()?))
}

fn authorize<'a>(request: &'a str, endpoint: &Endpoint) -> Result<Query<'a>> {
    let mut lines = request.split("\r\n");
    let path = lines
        .next()
        .and_then(|s| s.strip_prefix("GET "))
        .and_then(|s| {
            s.strip_suffix(" HTTP/1.1")
                .or_else(|| s.strip_suffix(" HTTP/1.0"))
        })
        .ok_or(BAD)?;
    let mut auth = false;
    let mut host = false;
    for line in lines.take_while(|s| !s.is_empty()) {
        let (key, val) = line.split_once(':').ok_or(BAD)?;
        match key.to_ascii_lowercase().as_str() {
            "authorization"
                if !auth && val.trim().strip_prefix("Bearer ") == Some(&endpoint.token) =>
            {
                auth = true
            }
            "host" if !host && val.trim() == format!("127.0.0.1:{}", endpoint.port) => host = true,
            "authorization" | "host" | "origin" | "transfer-encoding" | "content-length" => {
                return Err(BAD)
            }
            _ => {}
        }
    }
    if !auth || !host {
        return Err(BAD);
    }
    Query::parse(path)
}
fn serve(
    mut stream: TcpStream,
    ep: &Endpoint,
    run: impl FnOnce(&Query) -> Result<Value>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut buf = [0u8; 8192];
    let mut n = 0;
    let start = std::time::Instant::now();
    while !buf[..n].ends_with(b"\r\n\r\n") {
        if n == buf.len() || start.elapsed() > Duration::from_secs(2) {
            return Ok(());
        }
        let size = stream.read(&mut buf[n..])?;
        if size == 0 {
            return Ok(());
        }
        n += size;
    }
    let (status, value) = match std::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|s| authorize(s, ep).ok())
    {
        None => ("403 Forbidden", json!({"error":"forbidden"})),
        Some(q) => match run(&q) {
            Ok(v) => ("200 OK", v),
            Err(e) => ("503 Service Unavailable", json!({"error":e})),
        },
    };
    let body = serde_json::to_vec(&value)?;
    write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",body.len())?;
    stream.write_all(&body)
}

pub fn start(app: &AppHandle) -> std::io::Result<()> {
    let root = app
        .path()
        .app_local_data_dir()
        .map_err(std::io::Error::other)?;
    fs::create_dir_all(&root)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let ep = Arc::new(Endpoint {
        port: listener.local_addr()?.port(),
        token: Uuid::new_v4().to_string(),
    });
    let mut file = tempfile::NamedTempFile::new_in(&root)?;
    serde_json::to_writer(file.as_file_mut(), &*ep)?;
    file.persist(root.join(FILE))?;
    let service = Arc::new(Service::default());
    let _ = interfaces(&service);
    // Bounded workers; a stalled client cannot spawn unbounded threads.
    for _ in 0..4 {
        let listener = listener.try_clone()?;
        let (app, root, ep, service) = (app.clone(), root.clone(), ep.clone(), service.clone());
        thread::Builder::new()
            .name("netdock-api".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(stream) = incoming else { break };
                    let _ = serve(stream, &ep, |q| query(&service, Some(&app), &root, q));
                }
            })?;
    }
    Ok(())
}

pub fn cleanup(app: &AppHandle) {
    if let Ok(root) = app.path().app_local_data_dir() {
        let _ = fs::remove_file(root.join(FILE));
    }
}

fn fetch(root: &Path, path: &str) -> Result<Value> {
    let file = root.join(FILE);
    crate::bindings::check_local_file(&file).map_err(|_| OFFLINE)?;
    let ep: Endpoint =
        serde_json::from_slice(&fs::read(file).map_err(|_| OFFLINE)?).map_err(|_| OFFLINE)?;
    Uuid::parse_str(&ep.token).map_err(|_| OFFLINE)?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|_| OFFLINE)?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|_| OFFLINE)?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|_| OFFLINE)?;
    write!(stream,"GET {path} HTTP/1.0\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",ep.token).map_err(|_|OFFLINE)?;
    let mut out = String::new();
    stream
        .take(MAX_BODY + 1)
        .read_to_string(&mut out)
        .map_err(|_| OFFLINE)?;
    if out.len() as u64 > MAX_BODY {
        return Err("结果超过 64 MiB，请缩短统计时间或指定 --limit");
    }
    let (header, body) = out.split_once("\r\n\r\n").ok_or(OFFLINE)?;
    if !header.starts_with("HTTP/1.1 200 ") {
        return Err("接口拒绝请求或数据源暂不可用");
    }
    serde_json::from_str(body).map_err(|_| OFFLINE)
}

fn cli(args: &[String]) -> Result<Value> {
    let topic = args.first().map(String::as_str).unwrap_or("status");
    if matches!(topic, "help" | "-h" | "--help") {
        return Ok(
            json!({"usage":USAGE,"topics":TOPICS,"offline":["status","singbox","rules","nodes","subscriptions","landings","stats","apps","sites","all"],
            "api":"GET http://127.0.0.1:<port>/v1/<topic>","endpointFile":data_dir()?.join(FILE),"authentication":"Authorization: Bearer <token>"}),
        );
    }
    let mut opts = args.iter().skip(1);
    let mut offline = false;
    let mut params = Vec::new();
    while let Some(key) = opts.next() {
        match key.as_str() {
            "--offline" => offline = true,
            "--json" => {}
            "--days" | "--channel" | "--limit" => {
                let val = opts.next().ok_or(BAD)?;
                if !val.bytes().all(|c| c.is_ascii_alphanumeric()) {
                    return Err(BAD);
                }
                params.push(format!("{}={val}", &key[2..]));
            }
            _ => return Err(BAD),
        }
    }
    if !TOPICS.contains(&topic) {
        return Err(BAD);
    }
    let mut path = format!("/v1/{topic}");
    if !params.is_empty() {
        path.push('?');
        path.push_str(&params.join("&"));
    }
    let q = Query::parse(&path)?;
    let root = data_dir()?;
    if offline {
        query(&Service::default(), None, &root, &q)
    } else {
        fetch(&root, &path)
    }
}

pub fn dispatch() {
    // Windows can require elevation for the desktop executable by path.
    // The CLI distribution shares its code but never enters the GUI/worker paths.
    let standalone = std::env::current_exe().ok().is_some_and(|path| {
        path.file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case(std::ffi::OsStr::new("netdock-cli")))
    });
    let mut cli_args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    match cli_args.first().map(String::as_str) {
        Some("cli" | "--cli") => {
            cli_args.remove(0);
        }
        Some("--help" | "-h") => cli_args = vec!["help".into()],
        _ if standalone => {}
        _ => return,
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::*;
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        if stdout.is_null() || stdout == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    let (value, code) = match cli(&cli_args) {
        Ok(v) => (v, 0),
        Err(e) => (json!({"error":e,"usage":USAGE}), 1),
    };
    let mut out = std::io::stdout().lock();
    let _ = serde_json::to_writer(&mut out, &value);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_only_authenticated_loopback_reads() {
        let ep = Endpoint {
            token: "secret".into(),
            port: 1234,
        };
        let raw="GET /v1/sites?days=7&channel=proxy&limit=20 HTTP/1.1\r\nHost: 127.0.0.1:1234\r\nAuthorization: Bearer secret\r\n\r\n";
        let q = authorize(raw, &ep).unwrap();
        assert_eq!(
            (q.topic, q.days, q.channel, q.limit),
            ("sites", 7, "proxy", Some(20))
        );
        for bad in [
            raw.replace("GET ", "POST "),
            raw.replace("secret", "wrong"),
            raw.replace("secret", "secret\r\nOrigin: https://example.invalid"),
            raw.replace("sites", "stop"),
            raw.replace("127.0.0.1", "remote.invalid"),
            raw.replace("days=7", "days=99"),
            raw.replace("proxy", "anything"),
            raw.replace("sites", "../singbox"),
            raw.replace("Authorization", "Missing"),
        ] {
            assert!(authorize(&bad, &ep).is_err());
        }
        assert!(cli(&["stop".into()]).is_err());
        assert!(cli(&[
            "rules".into(),
            "--offline".into(),
            "--limit".into(),
            "5".into()
        ])
        .is_err());
    }

    #[test]
    fn http_client_and_server_roundtrip_on_private_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint {
            port: listener.local_addr().unwrap().port(),
            token: Uuid::new_v4().to_string(),
        };
        fs::write(root.join(FILE), serde_json::to_vec(&ep).unwrap()).unwrap();
        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            serve(s, &ep, |q| {
                Ok(json!({"topic":q.topic,"days":q.days,"channel":q.channel}))
            })
            .unwrap();
        });
        let result = fetch(&root, "/v1/apps?days=30&channel=oc").unwrap();
        assert_eq!(result, json!({"topic":"apps","days":30,"channel":"oc"}));
        server.join().unwrap();
    }
}
