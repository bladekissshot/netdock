//! Edit and refresh subscription sources. No conversion service or
//! provider-supplied executable/configuration is used. Errors omit all URLs,
//! payloads and curl output. Each group is replaced as a whole or retained.
use super::import::{self, Node, Snapshot};
use base64::{
    engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT},
    Engine as _,
};
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    io::{Read, Write},
    process::{Command, Stdio},
};
#[cfg(windows)]
use std::{
    ffi::OsString,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
};
use tauri::Url;
#[cfg(windows)]
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};
use zeroize::Zeroizing;

const LIMIT: usize = 4 * 1024 * 1024;
const DOWNLOAD: &str = "下载失败，请检查 HTTPS、证书、订阅有效期和网络";
const FORMAT: &str = "仅支持分享链接列表或其 Base64 编码";
const BAD: &str = "分享链接字段不完整或格式无效";
const UNSUPPORTED: &str = "包含不支持的协议、传输或附加选项";
type Decode<T> = Result<T, &'static str>;

fn enabled(group: &Value) -> bool {
    // The first import format only included enabled groups and omitted the flag.
    group.get("enabled").is_none_or(|v| v == true)
}

// Called only by the explicit subscription editor. Never merge this data
// into the status/catalog returned during background refresh.
pub fn list(snapshot: &Snapshot) -> Value {
    let counts = snapshot.subscription_counts();
    Value::Array(
        snapshot
            .subscriptions
            .iter()
            .map(|group| {
                let id = group["id"].as_str().unwrap_or_default();
                json!({
                    "id": id, "name": group["name"], "url": group["url"],
                    "userAgent": group["userAgent"].as_str().unwrap_or_default(),
                    "filter": group["filter"].as_str().unwrap_or_default(),
                    "enabled": enabled(group), "count": counts.get(id).copied().unwrap_or_default()
                })
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    id: String,
    name: String,
    url: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    filter: String,
    enabled: bool,
}

fn matcher(filter: &str) -> Decode<Option<Regex>> {
    if filter.is_empty() {
        return Ok(None);
    }
    if filter.len() > 1024 || filter.chars().any(char::is_control) {
        return Err("筛选表达式请限制在 1024 字节内，不含控制字符");
    }
    RegexBuilder::new(filter)
        .case_insensitive(true)
        .nest_limit(32)
        .size_limit(1024 * 1024)
        .dfa_size_limit(1024 * 1024)
        .build()
        .map(Some)
        .map_err(|_| "筛选正则无效或过于复杂，不支持环视或反向引用")
}

// Metadata edits never fetch, remove or rename a node. Only a successful
// refresh may replace a group's managed entries. Return the stable group ID.
pub fn edit(snapshot: &mut Snapshot, group: Value) -> Result<String, String> {
    let input: Input = serde_json::from_value(group).map_err(|_| "订阅字段类型不正确")?;
    let index = if input.id.is_empty() {
        None
    } else {
        Some(
            snapshot
                .subscriptions
                .iter()
                .position(|s| s["id"] == input.id)
                .ok_or("订阅已不存在，请重新打开订阅管理")?,
        )
    };
    let mut name = input.name.trim().to_owned();
    if name.chars().count() > 96 || input.name.chars().any(char::is_control) || name.contains("://")
    {
        return Err("名称最多 96 个字符，不能包含网址或控制字符".into());
    }
    let taken: HashSet<String> = snapshot
        .subscriptions
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != index)
        .filter_map(|(_, sub)| sub["name"].as_str().map(|s| s.trim().to_lowercase()))
        .collect();
    if name.is_empty() {
        name = (1..=snapshot.subscriptions.len() + 1)
            .map(|n| format!("订阅 {n}"))
            .find(|s| !taken.contains(s))
            .ok_or("无法自动命名")?;
    } else if taken.contains(&name.to_lowercase()) {
        return Err("已存在同名订阅，请修改名称".into());
    }
    matcher(&input.filter)?;
    let id = if index.is_none() {
        uuid::Uuid::new_v4().to_string()
    } else {
        input.id
    };
    let entry = json!({"id": id, "name": name, "url": input.url.trim(),
        "userAgent": input.user_agent, "filter":input.filter, "enabled": input.enabled});
    curl_input(&entry)?;
    let mut candidate = snapshot.clone();
    if let Some(i) = index {
        candidate.subscriptions[i] = entry;
    } else {
        candidate.subscriptions.push(entry);
    }
    import::refresh_catalog(&mut candidate)?;
    *snapshot = candidate;
    Ok(id)
}

pub fn refresh(snapshot: &mut Snapshot) -> Result<String, String> {
    refresh_groups(snapshot, None, download)
}

pub fn refresh_one(snapshot: &mut Snapshot, id: &str) -> Result<String, String> {
    refresh_groups(snapshot, Some(id), download)
}

fn refresh_groups(
    snapshot: &mut Snapshot,
    requested: Option<&str>,
    mut fetch: impl FnMut(&Value) -> Decode<Zeroizing<Vec<u8>>>,
) -> Result<String, String> {
    if snapshot.subscriptions.is_empty() {
        return Err("尚无可更新的订阅，请先导入".into());
    }
    let mut skipped = Vec::new();
    let mut updated = 0;
    for (i, group) in snapshot.subscriptions.clone().iter().enumerate() {
        if !requested.map_or_else(|| enabled(group), |id| group["id"] == id) {
            continue;
        }
        let prefix = format!("第 {} 组订阅", i + 1);
        let result = (|| -> Result<usize, String> {
            let id = group["id"].as_str().ok_or("订阅编号缺失")?.to_owned();
            let filter = match group.get("filter") {
                Some(value) => matcher(value.as_str().ok_or("筛选表达式必须是文本")?)?,
                None => None,
            };
            let data = fetch(group)?;
            let mut nodes = parse(&data)?;
            if let Some(filter) = filter {
                nodes.retain(|node| filter.is_match(&node.name));
                if nodes.is_empty() {
                    return Err("筛选后没有可用节点".into());
                }
            }
            let count = nodes.len();
            // replace validates the complete candidate, including the existing
            // default and ISP filter, before committing this group.
            import::replace(snapshot, vec![(id, nodes)])?;
            Ok(count)
        })();
        match result {
            Ok(count) if requested.is_some() => {
                return Ok(format!("已更新订阅，共 {count} 个节点"))
            }
            Ok(_) => updated += 1,
            Err(e) => skipped.push(format!("{prefix}已保留原节点（{e}）")),
        }
    }
    if updated == 0 && skipped.is_empty() {
        return Err(if requested.is_some() {
            "订阅已不存在，请重新选择"
        } else {
            "没有参与批量更新的订阅，可单独选择一组更新"
        }
        .into());
    }
    if updated == 0 {
        return Err(skipped.join("。"));
    }
    Ok(format!(
        "已更新 {updated} / {} 组订阅。{}",
        updated + skipped.len(),
        skipped.join("。")
    ))
}

fn curl_input(group: &Value) -> Decode<Zeroizing<String>> {
    let raw = group["url"].as_str().ok_or(DOWNLOAD)?;
    let mut agent = group["userAgent"].as_str().unwrap_or_default();
    if agent.is_empty() {
        // Ask for the same share-link dialect as the imported client.
        agent = "v2rayN/7.22.7";
    }
    // Reject quoted-config escapes and line injection rather than attempting
    // to reinterpret arbitrary curl configuration.
    if raw.len() > 8192
        || agent.len() > 512
        || [raw, agent]
            .iter()
            .any(|s| s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\')))
        || !raw.starts_with("https://")
        || raw.chars().any(char::is_whitespace)
    {
        return Err("需要单个有效的 HTTPS 订阅地址和合法 User-Agent");
    }
    let url = Url::parse(raw).map_err(|_| "HTTPS 订阅地址格式不正确")?;
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("订阅地址禁止嵌入用户名、密码或片段");
    }
    Ok(Zeroizing::new(format!(
        "url = \"{raw}\"\nuser-agent = \"{agent}\"\n"
    )))
}

fn download(group: &Value) -> Decode<Zeroizing<Vec<u8>>> {
    let input = curl_input(group)?;
    #[cfg(windows)]
    let mut cmd = {
        let mut path = [0u16; 1024];
        let count = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if count == 0 || count >= path.len() {
            return Err("无法定位 Windows 系统目录");
        }
        let curl = PathBuf::from(OsString::from_wide(&path[..count])).join("curl.exe");
        let mut cmd = Command::new(curl);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("/usr/bin/curl");
    let mut child = cmd
        .args([
            "-q",
            "--silent",
            "--globoff",
            "--proto",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "--max-filesize",
            &LIMIT.to_string(),
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "无法启动系统 curl")?;
    let mut data = Zeroizing::new(Vec::new());
    let write = child
        .stdin
        .take()
        .ok_or(DOWNLOAD)?
        .write_all(input.as_bytes());
    let read = child
        .stdout
        .take()
        .ok_or(DOWNLOAD)?
        .take((LIMIT + 4) as u64)
        .read_to_end(&mut data);
    let status = child.wait().map_err(|_| DOWNLOAD)?;
    if write.is_err() || read.is_err() || !status.success() || data.len() > LIMIT + 3 {
        return Err(DOWNLOAD);
    }
    if data.ends_with(b"403") {
        return Err("服务器拒绝访问，HTTP 403");
    }
    if !data.ends_with(b"200") {
        return Err("未收到 HTTP 200，不自动跟随重定向");
    }
    let end = data.len() - 3;
    data.truncate(end);
    Ok(data)
}

fn base64(raw: &str) -> Decode<Zeroizing<Vec<u8>>> {
    let clean = Zeroizing::new(
        raw.bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<_>>(),
    );
    STANDARD_PAD_INDIFFERENT
        .decode(&*clean)
        .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode(&*clean))
        .map(Zeroizing::new)
        .map_err(|_| FORMAT)
}

fn parse(bytes: &[u8]) -> Result<Vec<Node>, String> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| FORMAT)?
        .trim_start_matches('\u{feff}');
    let decoded;
    let text = if raw.contains("://") {
        raw
    } else {
        decoded = base64(raw)?;
        std::str::from_utf8(&decoded)
            .map_err(|_| FORMAT)?
            .trim_start_matches('\u{feff}')
    };
    let mut nodes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if nodes.len() >= 10_000 || line.len() > 32_768 {
            return Err("订阅内容超过限制".into());
        }
        nodes.push(link(line).map_err(|e| format!("第 {} 行{e}", index + 1))?);
    }
    if nodes.is_empty() {
        return Err("订阅为空，已保留原节点".into());
    }
    Ok(nodes)
}

fn decode(raw: &str) -> Decode<String> {
    percent_decode_str(raw)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| BAD)
}

fn node(name: String, outbound: Value) -> Decode<Node> {
    let name = name.trim();
    if name.is_empty() || name.len() > 1024 || name.chars().any(char::is_control) {
        return Err("缺少有效节点名称，无法匹配原线路");
    }
    Ok(Node {
        name: name.to_owned(),
        outbound,
    })
}

#[derive(Default)]
struct Options(BTreeMap<String, String>);
impl Options {
    fn put(&mut self, key: &str, val: &str) -> Decode<()> {
        let key = key.to_ascii_lowercase();
        let key = match key.as_str() {
            "allowinsecure" | "allow_insecure" | "skip-cert-verify" => "insecure",
            "peer" => "sni",
            k => k,
        };
        if val.is_empty() {
            return Ok(());
        }
        if val.chars().any(char::is_control) || val.contains('\u{fffd}') {
            return Err(BAD);
        }
        if self
            .0
            .insert(key.into(), val.into())
            .is_some_and(|prev| prev != val)
        {
            return Err("同一参数出现冲突值");
        }
        Ok(())
    }

    fn take(&mut self, key: &str) -> String {
        self.0.remove(key).unwrap_or_default()
    }

    fn apply(&mut self, out: &mut Value) -> Decode<()> {
        let security = self.take("security");
        let reality = security == "reality";
        if !matches!(security.as_str(), "tls" | "reality" | "")
            || (reality && out["type"] != "vless")
            || (out["type"] == "vless" && security.is_empty())
        {
            return Err(UNSUPPORTED);
        }
        if !security.is_empty() || out["type"] != "vmess" {
            let insecure = match self.take("insecure").to_ascii_lowercase().as_str() {
                "" | "false" | "0" => false,
                "true" | "1" if !reality => true,
                _ => return Err(BAD),
            };
            let mut tls = json!({"enabled":true,"insecure":insecure});
            let sni = self.take("sni");
            if !sni.is_empty() {
                tls["server_name"] = json!(sni);
            }
            let fp = self.take("fp");
            if !fp.is_empty() || reality {
                tls["utls"] =
                    json!({"enabled":true,"fingerprint":if fp.is_empty() {"chrome"} else {&fp}});
            }
            let alpn = self.take("alpn");
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
            }
            if reality {
                let key = self.take("pbk");
                let sid = self.take("sid");
                if URL_SAFE_PAD_INDIFFERENT
                    .decode(&key)
                    .map_err(|_| BAD)?
                    .len()
                    != 32
                    || sid.len() > 16
                    || !sid.len().is_multiple_of(2)
                    || !sid.bytes().all(|b| b.is_ascii_hexdigit())
                    || !matches!(self.take("spx").as_str(), "" | "/")
                {
                    return Err(BAD);
                }
                tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":sid});
            }
            out["tls"] = tls;
        }
        let transport = self.take("type");
        match transport.as_str() {
            "" | "tcp" | "raw" => {
                if !matches!(self.take("headertype").as_str(), "" | "none")
                    || !matches!(self.take("quicsecurity").as_str(), "" | "none")
                {
                    return Err(UNSUPPORTED);
                }
            }
            "ws" if out["type"] != "anytls" => {
                let path = self.take("path");
                let host = self.take("host");
                out["transport"] =
                    json!({"type":"ws","path":if path.is_empty() {"/"} else {&path}});
                if !host.is_empty() {
                    out["transport"]["headers"] = json!({"Host":host});
                }
            }
            "grpc"
                if out["type"] != "anytls" && matches!(self.take("mode").as_str(), "" | "gun") =>
            {
                out["transport"] = json!({"type":"grpc","service_name":self.take("servicename")});
            }
            _ => return Err(UNSUPPORTED),
        }
        if !self.0.is_empty() {
            return Err(UNSUPPORTED);
        }
        Ok(())
    }
}

fn link(line: &str) -> Decode<Node> {
    if let Some(body) = line.strip_prefix("vmess://") {
        return vmess(body);
    }
    let url = Url::parse(line).map_err(|_| BAD)?;
    if !matches!(url.path(), "" | "/") {
        return Err(UNSUPPORTED);
    }
    let host = url.host_str().ok_or(BAD)?.trim_matches(['[', ']']);
    let port = url.port().filter(|p| *p != 0).ok_or(BAD)?;
    let name = decode(url.fragment().ok_or(BAD)?)?;
    let mut options = Options::default();
    for (key, val) in url.query_pairs() {
        options.put(&key, &val)?;
    }
    let mut out = json!({"type":url.scheme(),"server":host,"server_port":port});
    let mut id = decode(url.username())?;
    if let Some(extra) = url.password() {
        id.push(':');
        id.push_str(&decode(extra)?);
    }
    if id.is_empty() || host.is_empty() {
        return Err(BAD);
    }
    match url.scheme() {
        "anytls" | "trojan" => out["password"] = json!(id),
        "vless" => {
            out["uuid"] = json!(uuid::Uuid::parse_str(&id).map_err(|_| BAD)?.to_string());
            if !matches!(options.take("encryption").as_str(), "" | "none") {
                return Err(UNSUPPORTED);
            }
            let flow = options.take("flow");
            if !matches!(flow.as_str(), "" | "xtls-rprx-vision") {
                return Err(UNSUPPORTED);
            }
            out["flow"] = json!(flow);
        }
        _ => return Err(UNSUPPORTED),
    }
    options.apply(&mut out)?;
    node(name, out)
}

fn vmess(body: &str) -> Decode<Node> {
    let record: Value = serde_json::from_slice(&base64(body)?).map_err(|_| BAD)?;
    let mut q = Options::default();
    for (key, v) in record.as_object().ok_or(BAD)? {
        let text = match v {
            Value::String(s) => s.clone(),
            Value::Number(_) | Value::Bool(_) => v.to_string(),
            Value::Null => continue,
            _ => return Err(UNSUPPORTED),
        };
        match key.as_str() {
            "v" if text == "2" => (),
            "type" if matches!(text.as_str(), "" | "none") => (),
            "type" => return Err(UNSUPPORTED),
            "tls" if text == "none" => (),
            "tls" => q.put("security", &text)?,
            "net" => q.put("type", &text)?,
            _ => q.put(key, &text)?,
        }
    }
    let name = q.take("ps");
    let id = uuid::Uuid::parse_str(&q.take("id")).map_err(|_| BAD)?;
    let address = q.take("add");
    let port: u16 = q.take("port").parse().map_err(|_| BAD)?;
    if address.is_empty() || port == 0 || !matches!(q.take("aid").as_str(), "" | "0") {
        return Err(BAD);
    }
    let cipher = q.take("scy");
    if !matches!(
        cipher.as_str(),
        "" | "auto" | "aes-128-gcm" | "chacha20-poly1305"
    ) {
        return Err(UNSUPPORTED);
    }
    let mut out = json!({"type":"vmess","uuid":id.to_string(),"server":address,"server_port":port,
        "security":if cipher.is_empty() {"auto"} else {&cipher}});
    q.apply(&mut out)?;
    node(name, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    const ANY: &str = "anytls://sample%3A%2F%40@edge.example.invalid:443?security=tls&sni=server.invalid&fp=chrome&allowInsecure=1#%E6%B5%8B%E8%AF%95%2001";
    const ID: &str = "00000000-0000-4000-8000-000000000001";

    fn fixture() -> Snapshot {
        let mut s: Snapshot = serde_json::from_value(json!({
            "subscriptions":[{"id":"original","name":"订阅 1","url":"https://old.invalid/source"}],
            "defaultNode":"one", "ispSource":"original", "ispFilter":"^route", "landing":"isp",
            "nodes":[
                {"id":"one","name":"Route","managed":true,"subscription":"original",
                 "outbound":{"type":"anytls","server":"old.invalid"}},
                {"id":"isp","name":"ISP","managed":false,"subscription":"original",
                 "outbound":{"type":"socks","server":"192.0.2.1"}}
            ],
            "routingArchive":[], "template":{"route":{"rules":[]}}
        }))
        .unwrap();
        import::refresh_catalog(&mut s).unwrap();
        s
    }

    fn new_group() -> Value {
        json!({"id":"","name":"","url":"https://new.invalid/private","userAgent":"Client/1",
            "filter":"^test", "enabled":false})
    }

    #[test]
    fn changes_metadata_without_fetching_or_exposing_urls_in_the_catalog() {
        let mut s = fixture();
        let id = edit(&mut s, new_group()).unwrap();
        let mut groups = list(&s);
        assert_eq!(groups[0]["enabled"], true);
        assert_eq!(groups[0]["count"], 1);
        assert_eq!(groups[1]["name"], "订阅 2");
        assert_eq!(groups[1]["count"], 0);
        assert_eq!(groups[1]["id"], id);
        assert_eq!(groups[1]["userAgent"], "Client/1");
        groups[0]["name"] = json!("New name");
        groups[0]["url"] = json!("https://changed.invalid/secret");
        let saved = edit(&mut s, groups[0].clone()).unwrap();
        assert_eq!(saved, "original");
        assert_eq!(list(&s)[0], groups[0]);
        assert_eq!(s.catalog["nodes"][0]["group"], "New name");
        assert_eq!(s.catalog["nodes"][0]["id"], "one");
        assert_eq!(s.catalog["isp"][0]["id"], "one");
        assert!(!s.catalog.to_string().contains(".invalid"));
        assert_eq!(serde_json::to_value(&s).unwrap()["nodes"][1]["id"], "isp");
    }

    #[test]
    fn invalid_edit_or_unknown_id_cannot_create_or_mutate_a_group() {
        let mut s = fixture();
        let before = serde_json::to_vec(&s).unwrap();
        for (field, bad) in [
            ("id", "stale"),
            ("name", "  订阅 1  "),
            ("name", "A\nB"),
            ("filter", "(?=X)"),
            ("url", "http://example.invalid"),
            ("userAgent", "one\ntwo"),
        ] {
            let mut item = new_group();
            item[field] = json!(bad);
            assert!(edit(&mut s, item).is_err());
        }
        assert!(matcher(&"x".repeat(1025)).is_err());
        assert!(refresh_one(&mut s, "unknown").is_err());
        assert_eq!(before, serde_json::to_vec(&s).unwrap());
    }

    #[test]
    fn disabled_groups_refresh_individually_and_filter_by_name() {
        let mut s = fixture();
        let id = edit(&mut s, new_group()).unwrap();
        let mut calls = Vec::new();
        refresh_groups(&mut s, None, |group| {
            calls.push(group["id"].clone());
            Ok(Zeroizing::new(
                b"anytls://pw@new.invalid:443#Route".to_vec(),
            ))
        })
        .unwrap();
        assert_eq!(calls, [json!("original")]);
        let body = b"anytls://pw@new.invalid:443#Test%20A\nanytls://pw@new.invalid:443#Other";
        refresh_groups(&mut s, Some(&id), |_| Ok(Zeroizing::new(body.to_vec()))).unwrap();
        assert_eq!(list(&s)[1]["count"], 1);
        assert_eq!(s.catalog["nodes"][1]["name"], "Test A");
        let before = serde_json::to_vec(&s).unwrap();
        assert!(refresh_groups(&mut s, Some(&id), |_| Ok(Zeroizing::new(
            ANY.as_bytes().to_vec()
        )))
        .is_err());
        assert!(refresh_groups(&mut s, Some(&id), |_| Err(DOWNLOAD)).is_err());
        assert_eq!(before, serde_json::to_vec(&s).unwrap());
    }

    #[test]
    fn partial_batch_retains_unavailable_groups_and_manual_nodes() {
        let mut s = fixture();
        let mut added = new_group();
        added["enabled"] = json!(true);
        edit(&mut s, added).unwrap();
        let result = refresh_groups(&mut s, None, |group| {
            if group["id"] == "original" {
                return Err(DOWNLOAD);
            }
            Ok(Zeroizing::new(b"anytls://pw@new.invalid:443#Test".to_vec()))
        })
        .unwrap();
        assert!(result.contains("1 / 2"));
        assert!(result.contains("已保留"));
        assert_eq!(list(&s)[1]["count"], 1);
        let data = serde_json::to_value(&s).unwrap();
        assert_eq!(data["nodes"][0]["outbound"]["server"], "old.invalid");
        assert_eq!(data["nodes"][1]["id"], "isp");
    }

    #[test]
    fn private_https_request_rejects_injected_directives() {
        let group = json!({"url":"https://group.invalid/subscribe?q=1","userAgent":""});
        let config = curl_input(&group).unwrap();
        assert_eq!(config.lines().count(), 2);
        for bad in [
            "file:///C:/demo",
            "http://group.invalid/",
            "https://user@group.invalid/",
            "https://group.invalid/\"\noutput=x",
        ] {
            assert!(curl_input(&json!({"url":bad})).is_err());
        }
        assert!(curl_input(&json!({"url":group["url"],"userAgent":"x\nurl = y"})).is_err());
    }

    #[test]
    fn accepts_complete_plain_and_wrapped_subscription_lists() {
        let reality = format!("vless://{ID}@[2001:db8::2]:443?encryption=none&security=reality&pbk={}&sid=0123&fp=chrome&sni=example.invalid&flow=xtls-rprx-vision&type=tcp#Demo", URL_SAFE_NO_PAD.encode([1; 32]));
        let list = format!("{ANY}\r\n{reality}\n");
        for sample in [
            list.clone(),
            STANDARD.encode(list.as_bytes()),
            URL_SAFE_NO_PAD.encode(list.as_bytes()),
        ] {
            let nodes = parse(sample.as_bytes()).unwrap();
            assert_eq!(nodes.len(), 2);
            assert_eq!(nodes[0].name, "测试 01");
            assert_eq!(nodes[0].outbound["password"], "sample:/@");
            assert_eq!(nodes[0].outbound["tls"]["insecure"], true);
            assert_eq!(nodes[1].outbound["server"], "2001:db8::2");
            assert_eq!(nodes[1].outbound["tls"]["reality"]["short_id"], "0123");
            assert_eq!(nodes[1].outbound["tls"]["insecure"], false);
            assert_eq!(nodes[1].outbound["flow"], "xtls-rprx-vision");
        }
    }

    #[test]
    fn maps_ws_trojan_and_vmess_share_links() {
        let t =
            link("trojan://password@edge.invalid:443?type=ws&path=%2Fsocket&host=net.invalid#Demo")
                .unwrap();
        assert_eq!(t.outbound["tls"]["enabled"], true);
        assert_eq!(t.outbound["transport"]["headers"]["Host"], "net.invalid");
        let data = json!({"ps":"Demo", "id":ID, "v":"2", "add":"test.invalid", "port":"443",
            "aid":0, "net":"ws", "type":"none", "tls":"tls", "host":"name.invalid", "path":"/demo"});
        let v = link(&format!("vmess://{}", STANDARD.encode(data.to_string()))).unwrap();
        assert_eq!(v.outbound["transport"]["path"], "/demo");
        assert_eq!(v.outbound["uuid"], ID);
    }

    #[test]
    fn never_returns_a_partial_group_or_reflects_untrusted_text() {
        assert!(parse(b"").is_err());
        for bad in [
            "other://sample@edge.invalid:443#Demo",
            "anytls://sample@edge.invalid:443?type=xhttp#Demo",
            "anytls://sample@edge.invalid:443?insecure=1&allowInsecure=0#Demo",
        ] {
            let err = parse(format!("{ANY}\n{bad}").as_bytes()).err().unwrap();
            assert!(err.contains("第 2 行"));
            assert!(!err.contains("sample"));
        }
    }
}
