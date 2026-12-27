use super::{json, refresh_catalog, same_landing, Record, Result, Snapshot, Value};
use serde::Deserialize;
use std::net::IpAddr;

const MISSING: &str = "未找到该 ISP 地址，请刷新后重试";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    id: String,
    name: String,
    server: String,
    expected_ip: Option<IpAddr>,
    port: u16,
    username: String,
    password: String,
    clear_auth: bool,
}

fn address(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return (!ip.is_unspecified() && !ip.is_multicast()).then(|| ip.to_string());
    }
    if !host.contains('.')
        || host.starts_with('.')
        || !host.bytes().any(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    super::suffix(&host).ok()
}

impl Record {
    fn exit_ip(&self) -> Option<IpAddr> {
        self.expected_ip
            .or_else(|| self.outbound["server"].as_str()?.parse().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
    }
}

impl Snapshot {
    pub(crate) fn landing_ip(&self, cfg: &Value) -> Option<IpAddr> {
        let selected = self
            .nodes
            .iter()
            .find(|n| n.id == self.landing && n.outbound["type"] == "socks")?;
        let mut paths = cfg["outbounds"]
            .as_array()?
            .iter()
            .filter(|n| n["type"] == "socks")
            .peekable();
        paths.peek()?;
        if !paths.all(|path| same_landing(path, &selected.outbound)) {
            return None;
        }
        selected.exit_ip()
    }

    // Only the subscriptions editor needs addresses. Never return credentials.
    pub(crate) fn landing_list(&self, active: Option<(&Value, Option<IpAddr>)>) -> Value {
        let live = active.and_then(|(cfg, _)| {
            cfg["outbounds"]
                .as_array()?
                .iter()
                .find(|n| n["type"] == "socks")
        });
        let entries: Vec<_> = self.nodes.iter().filter(|r| r.outbound["type"]=="socks").map(|r| {
            let node = &r.outbound;
            let auth = ["username","password"].iter().any(|k| node[*k].as_str().is_some_and(|s| !s.is_empty()));
            json!({"id":r.id,"name":r.name,"server":node["server"],"port":node["server_port"],
                "expectedIp":r.expected_ip,"auth":auth,"primary":self.landing==r.id,
                "live":live.is_some_and(|a| same_landing(a,node) && active.and_then(|(_,ip)|ip)==r.exit_ip())})
        }).collect();
        json!({"entries":entries,"running":live.map(|n| json!({"server":n["server"],"port":n["server_port"]}))})
    }

    pub(crate) fn change_landing(
        &mut self,
        action: &str,
        input: Value,
        active: Option<&Value>,
    ) -> Result<()> {
        let id = input["id"].as_str().ok_or(MISSING)?;
        let index = self
            .nodes
            .iter()
            .position(|n| n.id == id && n.outbound["type"] == "socks");
        match action {
            "useLanding" => {
                let item = &self.nodes[index.ok_or(MISSING)?];
                if item.outbound["server"].as_str().and_then(address).is_none()
                    || item.exit_ip().is_none()
                {
                    return Err("请先填写有效的 ISP 地址和预期出口 IP".into());
                }
                self.landing = item.id.clone();
            }
            "deleteLanding" => {
                let i = index.ok_or(MISSING)?;
                if self.landing == id
                    || active.is_some_and(|cfg| {
                        cfg["outbounds"].as_array().is_some_and(|out| {
                            out.iter().any(|n| {
                                n["type"] == "socks" && same_landing(n, &self.nodes[i].outbound)
                            })
                        })
                    })
                {
                    return Err("请先切换到其他 ISP 地址并生效，再删除此地址".into());
                }
                self.nodes.remove(i);
            }
            "saveLanding" => {
                let edit: Edit =
                    serde_json::from_value(input).map_err(|_| "请检查出口 IP 和端口（1–65535）")?;
                let server = address(&edit.server).ok_or("请填写有效的 IP 或网关域名")?;
                if edit.port == 0 {
                    return Err("请填写有效的端口（1–65535）".into());
                }
                if edit
                    .expected_ip
                    .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast())
                    || (server.parse::<IpAddr>().is_err() && edit.expected_ip.is_none())
                {
                    return Err("使用网关域名时，请填写有效的预期出口 IP".into());
                }
                if edit.name.chars().count() > 96 || edit.name.chars().any(char::is_control) {
                    return Err("ISP 名称最长 96 个字符，不能包含控制字符".into());
                }
                if self.nodes.iter().any(|r| {
                    r.id != edit.id
                        && r.outbound["type"] == "socks"
                        && r.outbound["server"].as_str().and_then(address).as_ref() == Some(&server)
                        && r.outbound["server_port"] == edit.port
                }) {
                    return Err("此 ISP 地址和端口已存在，请编辑原记录".into());
                }
                let mut record = if edit.id.is_empty() {
                    Record {
                        id: uuid::Uuid::new_v4().to_string(),
                        name: String::new(),
                        managed: false,
                        subscription: String::new(),
                        expected_ip: None,
                        outbound: json!({"type":"socks","version":"5"}),
                    }
                } else {
                    self.nodes[index.ok_or(MISSING)?].clone()
                };
                record.name = edit.name.trim().to_owned();
                record.managed = false;
                record.expected_ip = edit.expected_ip;
                let node = &mut record.outbound;
                let changed = node["server"].as_str().and_then(address).as_ref() != Some(&server)
                    || node["server_port"] != edit.port;
                if changed
                    && !edit.clear_auth
                    && edit.username.is_empty()
                    && edit.password.is_empty()
                    && ["username", "password"]
                        .iter()
                        .any(|k| node[*k].as_str().is_some_and(|s| !s.is_empty()))
                {
                    return Err("更换地址或端口时请重新填写用户名和密码，或选择清除原有认证".into());
                }
                node["server"] = json!(server);
                node["server_port"] = json!(edit.port);
                if edit.clear_auth {
                    node["username"] = json!("");
                    node["password"] = json!("");
                } else if !edit.username.is_empty() || !edit.password.is_empty() {
                    if edit.username.is_empty()
                        || edit.password.is_empty()
                        || edit.username.len() > 255
                        || edit.password.len() > 255
                    {
                        return Err("SOCKS5 用户名和密码需同时填写，每项最多 255 字节".into());
                    }
                    node["username"] = json!(edit.username);
                    node["password"] = json!(edit.password);
                }
                if let Some(i) = index {
                    self.nodes[i] = record;
                } else {
                    self.nodes.push(record);
                }
            }
            _ => return Err(MISSING.into()),
        }
        refresh_catalog(self)
    }
}
