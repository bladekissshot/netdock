//! Typed CLI settings. There is deliberately no free-form flags or script field:
//! the launcher runs elevated. Certificate contents and token seeds are not IPC data.
use super::Result;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    AnyConnect,
    Nc,
    Pulse,
    Gp,
    F5,
    Fortinet,
    Array,
}

impl Protocol {
    fn flag(&self) -> &'static str {
        match self {
            Self::AnyConnect => "anyconnect",
            Self::Nc => "nc",
            Self::Pulse => "pulse",
            Self::Gp => "gp",
            Self::F5 => "f5",
            Self::Fortinet => "fortinet",
            Self::Array => "array",
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum LogLevel {
    #[default]
    Default,
    Quiet,
    Verbose,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Options {
    pub(super) name: String,
    protocol: Protocol,
    interface_name: String,
    reconnect_seconds: u32,
    disable_udp: bool,
    log_level: LogLevel,
    pub(super) minimize: bool,
    pub(super) remember: bool,
    // None preserves the legacy CLI environment. An empty value explicitly disables proxies.
    proxy: Option<String>,
    ca_file: String,
    server_pin: String,
    certificate: String,
    key_file: String,
    system_id: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            name: "OpenConnect".into(),
            protocol: Protocol::default(),
            interface_name: String::new(),
            reconnect_seconds: 300,
            disable_udp: false,
            log_level: LogLevel::default(),
            minimize: false,
            remember: true,
            proxy: None,
            ca_file: String::new(),
            server_pin: String::new(),
            certificate: String::new(),
            key_file: String::new(),
            system_id: String::new(),
        }
    }
}

pub(super) fn gateway(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let target = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let url = tauri::Url::parse(&target).map_err(|_| "网关地址格式不正确")?;
    if !target.starts_with("https://")
        || !url.has_host()
        || target.starts_with("https:///")
        || target.len() > 360
        || !target.is_ascii()
        || target.chars().any(char::is_control)
        || url.port() == Some(0)
        || target.contains(['@', '?', '#', '\\', ' ', '%', '"'])
        || target.contains("/..")
        || target[8..].starts_with('-')
        || target[8..].contains("://")
    {
        return Err("网关只允许 HTTPS 主机、端口及路径，不得包含账号、查询参数或片段");
    }
    Ok(target)
}

fn full_pin(pin: &str) -> bool {
    if let Some(hex) = pin.strip_prefix("sha256:") {
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    pin.strip_prefix("pin-sha256:").is_some_and(|value| {
        value.len() == 44 && STANDARD.decode(value).is_ok_and(|bytes| bytes.len() == 32)
    })
}

fn proxy_flag(value: &str) -> Result<String> {
    if value.is_empty() {
        return Ok("--no-proxy".into());
    }
    let error = "代理仅支持 http://主机:端口 或 socks5://主机:端口，不能包含账号密码或路径";
    let url = tauri::Url::parse(value).map_err(|_| error)?;
    if !matches!(url.scheme(), "http" | "socks5")
        || !url.has_host()
        || !value.is_ascii()
        || value.len() > 260
        || value.chars().any(char::is_control)
        || value.contains(['@', '?', '#', '%', '\\', ' ', '"'])
        || !value.split_once("://").is_some_and(|(_, address)| {
            !address.contains('/')
                && address
                    .rsplit_once(':')
                    .is_some_and(|(_, port)| port.parse::<u16>().is_ok_and(|n| n > 0))
        })
    {
        return Err(error);
    }
    Ok(format!("--proxy={value}"))
}

impl Options {
    pub(super) fn arguments(&self) -> Result<Vec<String>> {
        if self.name.trim().is_empty()
            || self.name.chars().count() > 64
            || self.name.chars().any(char::is_control)
        {
            return Err("请填写 1–64 个字符的方案名称");
        }
        if self.reconnect_seconds > 86400 {
            return Err("重连超时需为 0–86400 秒");
        }
        let mut args = vec![
            format!("--protocol={}", self.protocol.flag()),
            format!("--reconnect-timeout={}", self.reconnect_seconds),
        ];
        if self.disable_udp {
            args.push("--no-dtls".into());
        }
        match self.log_level {
            LogLevel::Default => (),
            LogLevel::Quiet => args.push("--quiet".into()),
            LogLevel::Verbose => args.push("--verbose".into()),
        }
        if let Some(proxy) = &self.proxy {
            args.push(proxy_flag(proxy)?);
        }
        if !self.interface_name.is_empty() {
            if self.interface_name.chars().count() > 100
                || !self
                    .interface_name
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || " ._-()".contains(ch))
            {
                return Err("接口名仅允许文字、数字、空格、点、括号、下划线与短横线");
            }
            args.push(format!("--interface={}", self.interface_name));
        }
        if !self.server_pin.is_empty() {
            if !self.ca_file.is_empty() || !full_pin(&self.server_pin) {
                return Err("请选择 CA 或一条完整且已核实的 sha256: / pin-sha256: 公钥指纹");
            }
            args.push(format!("--servercert={}", self.server_pin));
        }
        if cfg!(target_os = "macos") && !self.system_id.is_empty() {
            return Err("macOS 请使用本地客户端证书");
        }
        if !self.system_id.is_empty() {
            if self.system_id.len() != 40
                || !self.system_id.bytes().all(|b| b.is_ascii_hexdigit())
                || !self.certificate.is_empty()
                || !self.key_file.is_empty()
            {
                return Err("系统证书须填写 40 位十六进制证书标识，且不能同时选择本地客户端证书");
            }
            args.push(format!(
                "--certificate=system:win:id={};type=cert",
                self.system_id
            ));
            args.push(format!(
                "--sslkey=system:win:id={};type=privkey",
                self.system_id
            ));
        }
        if !self.key_file.is_empty() && self.certificate.is_empty() {
            return Err("请先选择用户证书");
        }
        for (flag, path, allowed) in [
            ("cafile", &self.ca_file, &["pem", "crt", "cer", "der"][..]),
            (
                "certificate",
                &self.certificate,
                &["pem", "crt", "cer", "der", "p12", "pfx"][..],
            ),
            ("sslkey", &self.key_file, &["pem", "key", "der"][..]),
        ] {
            if path.is_empty() {
                continue;
            }
            let file = std::path::Path::new(path);
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            if !allowed.iter().any(|s| ext.eq_ignore_ascii_case(s))
                || path.chars().any(char::is_control)
                || path.len() > 500
            {
                return Err("证书或密钥文件的格式或路径不正确");
            }
            #[cfg(any(windows, target_os = "macos"))]
            crate::bindings::check_local_file(file)
                .map_err(|_| "请检查证书和密钥是否为可访问的本地文件")?;
            args.push(format!("--{flag}={path}"));
        }
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_gui_format_and_rejects_unsafe_inputs() {
        assert_eq!(
            gateway("vpn.example.invalid:443/team").unwrap(),
            "https://vpn.example.invalid:443/team"
        );
        for bad in [
            "--config=x",
            "https://",
            "host:0",
            "https://user@host",
            "https://host?x=1",
            "http://host",
            "host:65536",
        ] {
            assert!(gateway(bad).is_err(), "{bad}");
        }
        for bad in [
            "socks5://name:pass@proxy:9999",
            "file:///example",
            "http://host:8/path",
            "http://host",
            "http://host:0",
        ] {
            assert!(proxy_flag(bad).is_err());
        }
        assert!(!full_pin("sha256:abcd"));
        assert!(!full_pin("ACCEPT"));
        assert!(full_pin(&format!(
            "pin-sha256:{}",
            STANDARD.encode([0; 32])
        )));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn system_identity_uses_matching_references_and_not_private_material() {
        let id = "ab".repeat(20);
        let settings = Options {
            system_id: id.clone(),
            proxy: Some(String::new()),
            ..Default::default()
        };
        let args = settings.arguments().unwrap();
        assert!(args.contains(&format!("--certificate=system:win:id={id};type=cert")));
        assert!(args.contains(&format!("--sslkey=system:win:id={id};type=privkey")));
        assert!(args.contains(&"--no-proxy".to_owned()));
        assert!(Options {
            ca_file: "test.pem".into(),
            server_pin: format!("sha256:{}", "a".repeat(64)),
            ..Default::default()
        }
        .arguments()
        .is_err());
    }

    #[test]
    fn settings_map_to_separate_arguments_and_have_no_command_escape_hatch() {
        let options: Options = serde_json::from_value(serde_json::json!({
            "name":"Test", "protocol":"gp", "interfaceName":"Test VPN", "reconnectSeconds":25,
            "disableUdp":true, "proxy":"socks5://proxy.example.invalid:1080", "logLevel":"quiet"
        }))
        .unwrap();
        assert_eq!(
            options.arguments().unwrap(),
            [
                "--protocol=gp",
                "--reconnect-timeout=25",
                "--no-dtls",
                "--quiet",
                "--proxy=socks5://proxy.example.invalid:1080",
                "--interface=Test VPN"
            ]
        );
        assert!(serde_json::from_str::<Options>(r#"{"script":"unexpected"}"#).is_err());
        assert!(serde_json::from_str::<Options>(r#"{"protocol":"unknown"}"#).is_err());
        assert!(Options {
            key_file: "invalid.key".into(),
            ..Default::default()
        }
        .arguments()
        .is_err());
        assert!(Options {
            interface_name: "x&y".into(),
            ..Default::default()
        }
        .arguments()
        .is_err());
    }
}
