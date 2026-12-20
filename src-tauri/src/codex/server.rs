//! Short-lived, private Codex app-server client for the subscription profile.
//! Authentication and the loopback callback belong to Codex. Never return
//! account details, protocol errors or authorization links to the WebView.
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use zeroize::Zeroizing;

const RPC_TIMEOUT: Duration = Duration::from_secs(18);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(500);
const FRAME_LIMIT: u64 = 2 * 1024 * 1024;
const SERVER: &str = "无法启动 Codex 登录服务，请核对桌面版安装";
const CLOSED: &str = "Codex 登录服务中断，未确认订阅状态";
const PROTOCOL: &str = "Codex 登录服务返回格式不兼容，未确认订阅状态";
const PROVIDER: &str = "Codex 的默认服务商不是 OpenAI，请核对配置及组织策略";
const POLICY: &str = "当前 Codex 策略不允许 ChatGPT 登录或使用 OpenAI";
const LOGIN: &str = "未完成 ChatGPT 登录，请重新切换到订阅";
const LINK: &str = "未识别的 Codex 登录地址，已取消授权";

type Result<T> = std::result::Result<T, String>;
type Check<'a> = &'a mut dyn FnMut() -> Result<()>;

/// Only the browser callback receives the temporary, validated authorization URL.
pub fn ensure(
    exe: &Path,
    home: &Path,
    port: u16,
    mut check: impl FnMut() -> Result<()>,
    mut login: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    check()?;
    if port == 0 || !exe.is_absolute() || !home.is_absolute() {
        return Err(SERVER.into());
    }
    let proxy = format!("http://127.0.0.1:{port}");
    let mut command = Command::new(exe);
    command
        .args(["app-server", "--stdio"])
        .current_dir(home)
        .creation_flags(CREATE_NO_WINDOW)
        .env("CODEX_HOME", home)
        .env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("ALL_PROXY", &proxy)
        .env("NO_PROXY", "localhost,127.0.0.1,::1,[::1]")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Do not select an API identity from the launcher's environment.
    for key in [
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
        "OPENAI_BASE_URL",
        "CODEX_ACCESS_TOKEN",
    ] {
        command.env_remove(key);
    }
    let mut server = OwnedServer(command.spawn().map_err(|_| SERVER)?);
    let stdin = server.0.stdin.take().ok_or(SERVER)?;
    let stdout = server.0.stdout.take().ok_or(SERVER)?;
    let mut rpc = Client::new(stdin, stdout)?;
    rpc.run(&mut check, &mut login)
}

struct OwnedServer(Child);
impl Drop for OwnedServer {
    fn drop(&mut self) {
        // Closing our private stdin asks this instance to exit. Never touch an
        // existing daemon, GUI, account session or process selected by name.
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

struct Client<W> {
    input: W,
    incoming: Receiver<Value>,
    next: u32,
}

impl<W: Write> Client<W> {
    fn new(input: W, output: impl Read + Send + 'static) -> Result<Self> {
        let (tx, incoming) = mpsc::sync_channel(8);
        thread::Builder::new()
            .name("codex-login-read".into())
            .spawn(move || {
                let mut output = BufReader::new(output);
                loop {
                    let mut raw = Zeroizing::new(Vec::new());
                    if output
                        .by_ref()
                        .take(FRAME_LIMIT)
                        .read_until(b'\n', &mut raw)
                        .is_err()
                        || raw.last() != Some(&b'\n')
                    {
                        break;
                    }
                    let Ok(message) = serde_json::from_slice::<Value>(&raw) else {
                        break;
                    };
                    if (message.get("id").is_some()
                        || message["method"] == "account/login/completed")
                        && tx.send(message).is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|_| SERVER)?;
        Ok(Self {
            input,
            incoming,
            next: 0,
        })
    }

    fn send(&mut self, message: Value) -> Result<()> {
        writeln!(self.input, "{message}")
            .and_then(|_| self.input.flush())
            .map_err(|_| CLOSED.into())
    }

    fn receive(&self, deadline: Instant, check: Check<'_>, timeout: &str) -> Result<Value> {
        loop {
            check()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout.into());
            }
            match self.incoming.recv_timeout(POLL.min(remaining)) {
                Ok(message) => return Ok(message),
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => return Err(CLOSED.into()),
            }
        }
    }

    fn call(&mut self, method: &str, params: Value, check: Check<'_>) -> Result<Value> {
        check()?;
        self.next += 1;
        let id = self.next;
        self.send(json!({"id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + RPC_TIMEOUT;
        loop {
            let mut response = self.receive(deadline, check, "等待 Codex 服务响应超时")?;
            if response.get("method").is_some() || response["id"] != id {
                continue;
            }
            if !response["error"].is_null() {
                return Err(match method {
                    "account/login/start" => {
                        "Codex 未能发起 ChatGPT 授权，请核对登录策略和回调端口"
                    }
                    "account/read" => "Codex 无法读取账号状态",
                    "modelProvider/list" => "Codex 无法列出服务商，请核对客户端版本",
                    "configRequirements/read" => "Codex 无法确认登录策略",
                    _ => "无法初始化 Codex 登录服务",
                }
                .into());
            }
            return response
                .get_mut("result")
                .map(Value::take)
                .ok_or_else(|| PROTOCOL.into());
        }
    }

    fn provider(&mut self, check: Check<'_>) -> Result<()> {
        let result = self.call("modelProvider/list", json!({}), check)?;
        if result["defaultProviderId"] != "openai"
            || !result["data"].as_array().is_some_and(|providers| {
                providers.iter().any(|provider| provider["id"] == "openai")
            })
        {
            return Err(PROVIDER.into());
        }
        Ok(())
    }

    fn account(&mut self, check: Check<'_>) -> Result<bool> {
        let result = self.call("account/read", json!({"refreshToken":false}), check)?;
        match result.get("account") {
            Some(Value::Null) => Ok(false),
            Some(account) if account["type"] == "chatgpt" => Ok(true),
            Some(account) if account["type"] == "apiKey" => Ok(false),
            _ => Err(PROTOCOL.into()),
        }
    }

    fn run(&mut self, check: Check<'_>, login: &mut dyn FnMut(&str) -> Result<()>) -> Result<()> {
        self.call("initialize", json!({
            "clientInfo":{"name":"netdock","title":"NetDock","version":env!("CARGO_PKG_VERSION")},
            "capabilities":{"experimentalApi":false}
        }), check)?;
        self.send(json!({"method":"initialized"}))?;
        requirements(&self.call("configRequirements/read", json!({}), check)?)?;
        self.provider(check)?;
        if !self.account(check)? {
            let mut started = self.call("account/login/start", json!({"type":"chatgpt"}), check)?;
            let id = started["loginId"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or(PROTOCOL)?
                .to_owned();
            let result = (|| {
                if started["type"] != "chatgpt" {
                    return Err(PROTOCOL.into());
                }
                let Value::String(link) = started["authUrl"].take() else {
                    return Err(LINK.into());
                };
                let link = Zeroizing::new(link);
                validate_link(&link)?;
                check()?;
                login(&link)?;
                drop(link);
                let deadline = Instant::now() + LOGIN_TIMEOUT;
                loop {
                    let message =
                        self.receive(deadline, check, "等待 ChatGPT 授权超时，已取消本次登录")?;
                    if message["method"] == "account/login/completed"
                        && message["params"]["loginId"] == id
                    {
                        break if message["params"]["success"] == true {
                            Ok(())
                        } else {
                            Err(LOGIN.into())
                        };
                    }
                }
            })();
            if let Err(err) = result {
                // Best effort before EOF. Cancellation never signs out a saved user.
                self.next += 1;
                let _ = self.send(
                    json!({"id":self.next,"method":"account/login/cancel","params":{"loginId":id}}),
                );
                return Err(err);
            }
            if !self.account(check)? {
                return Err(LOGIN.into());
            }
            self.provider(check)?;
        }
        check()
    }
}

fn requirements(result: &Value) -> Result<()> {
    let Some(req) = result.get("requirements") else {
        return Err(PROTOCOL.into());
    };
    if req.is_null() {
        return Ok(());
    }
    if !req.is_object() {
        return Err(PROTOCOL.into());
    }
    for (key, target) in [
        ("allowedLoginMethods", "chatgpt"),
        ("allowedModelProviders", "openai"),
    ] {
        if !req[key].is_null()
            && !req[key]
                .as_array()
                .is_some_and(|allowed| allowed.iter().any(|v| v == target))
        {
            return Err(POLICY.into());
        }
    }
    if req["allowLocal"] == false
        || (!req["modelProvider"].is_null() && req["modelProvider"] != "openai")
    {
        return Err(POLICY.into());
    }
    Ok(())
}

pub(super) fn validate_link(link: &str) -> Result<()> {
    let url = tauri::Url::parse(link).map_err(|_| LINK)?;
    if link.len() > 16_384
        || link.chars().any(|c| c.is_control() || c.is_whitespace())
        || url.scheme() != "https"
        || !matches!(url.host_str(), Some("auth.openai.com" | "chatgpt.com"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err(LINK.into());
    }
    // Some official sign-in pages keep the callback in server-side state.
    // If the URL explicitly names a callback, require the app-server loopback.
    let mut redirects = url
        .query_pairs()
        .filter(|(name, _)| name.eq_ignore_ascii_case("redirect_uri"));
    let Some((_, callback)) = redirects.next() else {
        return Ok(());
    };
    let callback = tauri::Url::parse(&callback).map_err(|_| LINK)?;
    if redirects.next().is_some()
        || callback.scheme() != "http"
        || !matches!(
            callback.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        )
        || !callback.username().is_empty()
        || callback.password().is_some()
        || callback.port().is_none()
        || callback.path() != "/auth/callback"
        || callback.query().is_some()
        || callback.fragment().is_some()
    {
        return Err(LINK.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL:&str="https://auth.openai.com/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback";

    fn response(id: u32, result: Value) -> Value {
        json!({"id":id,"result":result})
    }
    fn openai(id: u32) -> Value {
        response(
            id,
            json!({"data":[{"id":"openai"}],"defaultProviderId":"openai"}),
        )
    }
    fn fixture(extra: Vec<Value>) -> Client<Vec<u8>> {
        let rows = [
            response(1, json!({})),
            response(2, json!({"requirements":null})),
            openai(3),
        ];
        let data = rows
            .into_iter()
            .chain(extra)
            .map(|v| format!("{v}\n"))
            .collect::<String>();
        Client::new(Vec::new(), std::io::Cursor::new(data.into_bytes())).unwrap()
    }
    fn start() -> Vec<Value> {
        vec![
            response(4, json!({"account":null})),
            response(5, json!({"type":"chatgpt","loginId":"demo","authUrl":URL})),
        ]
    }
    fn completed(id: &str, success: bool) -> Value {
        json!({"method":"account/login/completed","params":{"loginId":id,"success":success}})
    }

    #[test]
    fn policy_and_link_validation() {
        assert!(requirements(&json!({"requirements":{"allowedLoginMethods":["api"]}})).is_err());
        assert!(requirements(&json!({"requirements":{"allowedModelProviders":[]}})).is_err());
        assert!(requirements(&json!({"requirements":{"modelProvider":"other"}})).is_err());
        assert!(requirements(&json!({"requirements":{"allowedLoginMethods":["chatgpt"]}})).is_ok());
        assert!(validate_link(URL).is_ok());
        assert!(validate_link("https://chatgpt.com/auth/login").is_ok());
        for bad in [
            "http://auth.openai.com",
            "https://auth.openai.com.invalid/",
            "https://example.invalid@chatgpt.com/auth/login",
            "https://auth.openai.com:8443/",
            "https://auth.openai.com/?redirect_uri=http://example.invalid:1455/auth/callback",
            "https://auth.openai.com/?redirect_uri=http://localhost:1455/auth/callback&redirect_uri=ignored",
            "https://auth.openai.com/auth/login\n",
        ] {assert!(validate_link(bad).is_err());}
    }

    #[test]
    fn existing_login_needs_no_browser_or_account_mutation() {
        let mut rpc = fixture(vec![response(
            4,
            json!({"account":{"type":"chatgpt","planType":"free"}}),
        )]);
        rpc.run(&mut || Ok(()), &mut |_| panic!()).unwrap();
        let sent = String::from_utf8(rpc.input).unwrap();
        assert!(!sent.contains("login/start") && !sent.contains("logout"));
        assert!(sent.contains("\"refreshToken\":false"));
    }

    #[test]
    fn correlated_completion_requires_fresh_account_and_provider() {
        for (account, provider, ok) in [
            ("chatgpt", "openai", true),
            ("apiKey", "openai", false),
            ("chatgpt", "other", false),
        ] {
            let mut events = start();
            events.extend([
                completed("other", false),
                completed("demo", true),
                response(6, json!({"account":{"type":account}})),
                response(
                    7,
                    json!({"data":[{"id":"openai"}],"defaultProviderId":provider}),
                ),
            ]);
            let mut rpc = fixture(events);
            let mut seen = 0;
            assert_eq!(
                rpc.run(&mut || Ok(()), &mut |url| {
                    assert_eq!(url, URL);
                    seen += 1;
                    Ok(())
                })
                .is_ok(),
                ok
            );
            assert_eq!(seen, 1);
            assert!(!String::from_utf8(rpc.input).unwrap().contains(URL));
        }
    }

    #[test]
    fn lost_route_cancels_only_pending_login() {
        let mut rpc = fixture(start());
        let ready = std::cell::Cell::new(true);
        let result = rpc.run(
            &mut || {
                if ready.get() {
                    Ok(())
                } else {
                    Err("lost route".into())
                }
            },
            &mut |_| {
                ready.set(false);
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err(), "lost route");
        let sent = String::from_utf8(rpc.input).unwrap();
        assert!(sent.contains("account/login/cancel") && sent.contains("\"loginId\":\"demo\""));
        assert!(!sent.contains("logout"));
    }

    #[test]
    fn server_errors_are_not_reflected() {
        let mut rpc = fixture(vec![json!({"id":4,"error":{"message":"private-data"}})]);
        let err = rpc.run(&mut || Ok(()), &mut |_| panic!()).unwrap_err();
        assert!(!err.contains("private-data"));
    }
}
