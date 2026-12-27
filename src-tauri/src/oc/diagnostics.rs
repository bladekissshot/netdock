//! The structured event history uses fixed codes only. CLI text has a separate, redacted view.
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    Starting = 1,
    Started,
    Password,
    Challenge,
    Tls,
    Tunnel,
    Dtls,
    Reconnecting,
    Certificate,
    Authentication,
    Network,
    Adapter,
    InputRequired,
    Cancelled,
    Stopping,
    StopFailed,
    Exited,
    Failed,
    InputFailed,
    Timeout,
    Skipped,
    StartFailed,
    Preflight,
    Recovery,
    Cleaned,
    Paused,
    Backoff,
    Blocked,
    ShuttingDown,
    ShutdownFailed,
    ParentGone,
    ProbeStarted,
    ProbeRetry,
    ProbeOk,
    ProbeFailed,
    ProbeConfig,
}

impl Event {
    pub fn blocks_retry(self) -> bool {
        matches!(
            self,
            Self::Certificate
                | Self::Authentication
                | Self::Adapter
                | Self::InputRequired
                | Self::Challenge
                | Self::Timeout
                | Self::Cancelled
                | Self::InputFailed
        )
    }
    pub fn entry(self, time: u64, sequence: u64) -> Entry {
        use Event::*;
        let (level, message) = match self {
            Starting => ("info", "正在启动无窗口的 OpenConnect"),
            Started => ("info", "CLI 已在后台启动，等待网关响应"),
            Password => ("info", "等待系统安全窗口确认本次登录"),
            Challenge => ("info", "网关要求动态码，请查看系统安全窗口"),
            Tls => ("info", "与网关的 TLS 连接已建立"),
            Tunnel => ("info", "CLI 已配置隧道参数"),
            Dtls => ("info", "DTLS 通道已建立"),
            Reconnecting => ("warn", "隧道中断，CLI 正在尝试恢复"),
            Certificate => ("error", "网关证书校验失败，请与管理员核对信任配置"),
            Authentication => ("error", "网关认证未通过，请核对登录方式，避免连续重试"),
            Network => ("error", "网关连接失败，请检查网络、代理和 DNS"),
            Adapter => (
                "error",
                "隧道接口或网络脚本配置失败，请检查安装组件与系统授权",
            ),
            InputRequired => (
                "warn",
                "当前登录方式无法完成额外验证，请核对登录组或选择交互登录",
            ),
            Cancelled => ("warn", "本次授权或身份验证已取消"),
            Stopping => ("info", "已请求正常断开，等待 CLI 清理网络配置"),
            StopFailed => ("error", "未能确认后台客户端正常退出，没有强制结束进程"),
            Exited => ("info", "OpenConnect 已退出"),
            Failed => ("error", "客户端异常退出，请查看运行策略和后续检查结果"),
            InputFailed => ("error", "登录输入未完成，请重新核对认证要求"),
            Timeout => (
                "warn",
                "未观察到认证完成，已结束本次输入等待，请核对隧道状态",
            ),
            Skipped => ("info", "已有外部实例，仅观察，不接管或重复启动"),
            StartFailed => ("error", "自动连接未启动，请检查安装、凭据与系统授权"),
            Preflight => ("info", "启动预检：检查上次退出、运行策略和已有实例"),
            Recovery => ("warn", "上次未正常退出，正在复核旧会话与运行标记"),
            Cleaned => ("info", "上次运行记录已核对，未改动外部连接"),
            Paused => ("info", "已暂停本次运行的自动连接，手动连接可恢复"),
            Backoff => ("warn", "受管隧道遇到网络故障并已退出，将延时检查后重试"),
            Blocked => ("warn", "暂停自动操作，请核对外部实例、网络和身份验证"),
            ShuttingDown => ("info", "正在停止受管连接，等待后台完成清理"),
            ShutdownFailed => (
                "error",
                "未确认清理完成，NetDock 继续驻留。请取消验证弹窗、检查状态并重试退出",
            ),
            ParentGone => ("warn", "桌面进程异常结束，后台正在正常断开自有连接"),
            ProbeStarted => ("info", "开始内网连通性检测"),
            ProbeRetry => ("info", "首轮尚无成功响应，稍后在本轮时限内复核一次"),
            ProbeOk => ("info", "内网检测通过，至少一个目标可达"),
            ProbeFailed => ("warn", "本轮未收到有效响应，不代表 VPN 已断开"),
            ProbeConfig => ("warn", "本机检测目标未配置或配置无效"),
        };
        Entry {
            time,
            sequence,
            level,
            message,
        }
    }
    pub fn decode(code: u8) -> Option<Self> {
        use Event::*;
        [
            Starting,
            Started,
            Password,
            Challenge,
            Tls,
            Tunnel,
            Dtls,
            Reconnecting,
            Certificate,
            Authentication,
            Network,
            Adapter,
            InputRequired,
            Cancelled,
            Stopping,
            StopFailed,
            Exited,
            Failed,
            InputFailed,
            Timeout,
            Skipped,
            StartFailed,
            Preflight,
            Recovery,
            Cleaned,
            Paused,
            Backoff,
            Blocked,
            ShuttingDown,
            ShutdownFailed,
            ParentGone,
            ProbeStarted,
            ProbeRetry,
            ProbeOk,
            ProbeFailed,
            ProbeConfig,
        ]
        .into_iter()
        .find(|value| *value as u8 == code)
    }
}

#[derive(Serialize)]
pub struct Entry {
    pub time: u64,
    pub sequence: u64,
    pub level: &'static str,
    pub message: &'static str,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub entries: Vec<Entry>,
    pub session: Option<String>,
    pub phase: super::Phase,
    pub policy: super::Policy,
    #[cfg(any(windows, target_os = "macos"))]
    pub reachability: super::reachability::Status,
}

pub fn classify(line: &str) -> Option<Event> {
    use Event::*;
    let text = line.trim().to_ascii_lowercase();
    if text.starts_with("configured as ") {
        Some(Tunnel)
    } else if text.contains("established dtls connection") {
        Some(Dtls)
    } else if text.contains("connected to https on")
        || text.contains("ssl negotiation with") && text.contains("complete")
    {
        Some(Tls)
    } else if text.contains("certificate verify failed")
        || text.contains("server certificate verify failed")
        || text.contains("certificate does not match")
    {
        Some(Certificate)
    } else if text.contains("user input required") {
        Some(InputRequired)
    } else if text.contains("authentication failed")
        || text.contains("login failed")
        || text.contains("failed to obtain webvpn cookie")
    {
        Some(Authentication)
    } else if text.contains("failed to open tun")
        || text.contains("failed to configure tun")
        || text.contains("failed to create wintun")
        || text.contains("script returned error")
    {
        Some(Adapter)
    } else if text.contains("failed to connect")
        || text.contains("getaddrinfo failed")
        || text.contains("failed to resolve")
    {
        Some(Network)
    } else if text.contains("reconnecting") || text.contains("reconnect in ") {
        Some(Reconnecting)
    } else {
        None
    }
}

// Only a known, separate second-factor prompt may request one manual response.
// In particular, do not send input for arbitrary server messages or password retries.
pub fn challenge(line: &str) -> bool {
    if !line.trim_end().ends_with([':', '：']) {
        return false;
    }
    let prompt = line
        .trim()
        .trim_end_matches([':', '：'])
        .trim()
        .to_ascii_lowercase();
    matches!(
        prompt.as_str(),
        "otp"
            | "passcode"
            | "token"
            | "token code"
            | "verification code"
            | "one-time password"
            | "one time password"
            | "one-time passcode"
            | "second password"
            | "secondary password"
            | "password2"
            | "challenge response"
            | "mfa code"
            | "2fa code"
            | "动态密码"
            | "动态口令"
            | "动态码"
            | "验证码"
            | "二次验证码"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_forward_raw_lines() {
        for raw in [
            "Configured as private.invalid, with SSL",
            "private.invalid: Authentication failed",
            "Failed to connect to private.invalid",
        ] {
            let event = classify(raw).unwrap();
            assert_eq!(Event::decode(event as u8), Some(event));
            assert!(!serde_json::to_string(&event.entry(123, 1))
                .unwrap()
                .contains("private.invalid"));
        }
        assert!(classify("Cookie: session=do-not-log").is_none());
        assert!(classify("Password: example").is_none());
        assert!(Event::decode(255).is_none());
    }
    #[test]
    fn only_recognized_challenges() {
        assert!(challenge("Second Password: "));
        assert!(challenge("动态口令："));
        for text in [
            "Password:",
            "GROUP: [A|B]",
            "Enter yes to accept",
            "OTP: 123456",
            "new password:",
        ] {
            assert!(!challenge(text));
        }
    }
}
