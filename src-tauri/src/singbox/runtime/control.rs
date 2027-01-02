//! The worker alone constructs the controller. A caller cannot supply API
//! settings, an external bind address, a UI directory or a persistent token.
use super::listening;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const FAILED: &str = "无法确认运行中内核的节点选择，请检查托管状态";
const WAIT: Duration = Duration::from_secs(3);
pub(super) const MAX_REPLY: usize = 8 * 1024 * 1024;
#[cfg(windows)]
pub(super) const FRAME: usize = 23;

pub(super) struct Controller {
    pid: u32,
    port: u16,
    token: Zeroizing<[u8; 16]>,
}

impl Controller {
    pub(super) fn prepare(config: &mut Value) -> Result<Option<Self>, String> {
        if !config["outbounds"].as_array().is_some_and(|out| {
            out.iter()
                .any(|o| o["type"] == "selector" && o["tag"] == "proxy")
        }) {
            return Ok(None);
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| FAILED)?;
        let addr = listener.local_addr().map_err(|_| FAILED)?;
        let secret = Uuid::new_v4();
        config["experimental"] = json!({"clash_api":{"external_controller":addr.to_string(),"secret":secret.to_string()}});
        Ok(Some(Self {
            pid: 0,
            port: addr.port(),
            token: Zeroizing::new(secret.into_bytes()),
        }))
    }

    pub(super) fn bound(&self, pid: u32) -> bool {
        listening(pid, [self.port; 2], false)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn attach(&mut self, pid: u32) {
        self.pid = pid;
    }

    #[cfg(windows)]
    pub(super) fn ack(api: Option<&Self>, pid: u32) -> Zeroizing<[u8; FRAME]> {
        let mut ack = Zeroizing::new([0; FRAME]);
        ack[0] = 1;
        if let Some(api) = api {
            ack[1..5].copy_from_slice(&pid.to_le_bytes());
            ack[5..7].copy_from_slice(&api.port.to_le_bytes());
            ack[7..].copy_from_slice(&*api.token);
        }
        ack
    }

    #[cfg(windows)]
    pub(super) fn decode(ack: &[u8; FRAME]) -> Option<Self> {
        let pid = u32::from_le_bytes(ack[1..5].try_into().ok()?);
        if pid == 0 {
            return None;
        }
        Some(Self {
            pid,
            port: u16::from_le_bytes(ack[5..7].try_into().ok()?),
            token: Zeroizing::new(ack[7..].try_into().ok()?),
        })
    }

    fn request(&self, path: &str, next: Option<&str>) -> Result<String, String> {
        let dest = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let mut stream = TcpStream::connect_timeout(&dest, WAIT).map_err(|_| FAILED)?;
        if !self.bound(self.pid) {
            return Err(FAILED.into());
        }
        stream.set_read_timeout(Some(WAIT)).map_err(|_| FAILED)?;
        stream.set_write_timeout(Some(WAIT)).map_err(|_| FAILED)?;
        let body = next
            .map(|name| json!({"name":name}).to_string())
            .unwrap_or_default();
        let verb = if next.is_some() { "PUT" } else { "GET" };
        let token = Uuid::from_bytes(*self.token);
        write!(stream,"{verb} {path} HTTP/1.0\r\nHost: {dest}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).map_err(|_|FAILED)?;
        let mut reply = String::new();
        stream
            .take(MAX_REPLY as u64 + 1)
            .read_to_string(&mut reply)
            .map_err(|_| FAILED)?;
        if reply.len() > MAX_REPLY {
            return Err(FAILED.into());
        }
        let (header, body) = reply.split_once("\r\n\r\n").ok_or(FAILED)?;
        if !matches!(header.split_whitespace().nth(1), Some("200" | "204")) {
            return Err(FAILED.into());
        }
        Ok(body.into())
    }

    pub(super) fn connections(&self) -> Result<String, String> {
        self.request("/connections", None)
            .map_err(|_| "无法读取托管连接".into())
    }

    pub(super) fn select(&self, group: &str, next: &str) -> Result<(), String> {
        if !matches!(group, "proxy" | "isp" | "nd-isp-chain" | "nd-provider") {
            return Err(FAILED.into());
        }
        let path = format!("/proxies/{group}");
        self.request(&path, Some(next))?;
        let value: Value = serde_json::from_str(&self.request(&path, None)?).map_err(|_| FAILED)?;
        if value["now"] != next {
            return Err(FAILED.into());
        }
        Ok(())
    }
}
