use super::{default_bypass, Plan};
use std::{
    net::{Ipv4Addr, TcpListener},
    process::Command,
};

fn curl() -> Option<Command> {
    #[cfg(windows)]
    {
        use std::{os::windows::process::CommandExt, path::PathBuf};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        let mut curl =
            Command::new(PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/curl.exe"));
        curl.creation_flags(CREATE_NO_WINDOW);
        Some(curl)
    }
    #[cfg(target_os = "macos")]
    {
        Some(Command::new("/usr/bin/curl"))
    }
}
pub fn busy(plan: &Plan, own: Option<&Plan>) -> bool {
    #[cfg(windows)]
    if plan.tun
        && plan.system_proxy
        && !own.is_some_and(|a| a.tun && a.system_proxy && a.port == plan.port)
        && TcpListener::bind((super::MANAGED_IP, plan.port)).is_err()
    {
        return true;
    }
    [plan.port, plan.isp_port].into_iter().any(|p| {
        !own.is_some_and(|a| p == a.port || p == a.isp_port)
            && TcpListener::bind((Ipv4Addr::LOCALHOST, p)).is_err()
    })
}

pub(super) fn normalize_bypass(text: &str) -> Result<String, String> {
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in text
        .split([';', ',', '\n', '\r', '，', '；'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if cfg!(target_os = "macos") && raw.contains('/') {
            super::super::import::ip_range(raw)?;
            if seen.insert(raw.to_lowercase()) {
                entries.push(raw);
            }
            continue;
        }
        if raw.len() > 512
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "/\\?#@\"".contains(c))
            || (raw.contains(['<', '>']) && !raw.eq_ignore_ascii_case("<local>"))
        {
            return Err(
                "系统代理例外请填主机名、IP、通配符或 <local>，多项用分号或换行分隔。".into(),
            );
        }
        if seen.insert(raw.to_lowercase()) {
            entries.push(raw)
        }
    }
    let normalized = entries.join(";");
    if normalized.encode_utf16().count() > 16000 {
        return Err("系统代理例外列表过长".into());
    }
    Ok(normalized)
}

pub fn normalize(plan: &mut Plan) -> Result<(), String> {
    if plan.clear_proxy && plan.system_proxy {
        return Err("不能同时设置和清除系统代理".into());
    }
    plan.bypass = Some(match &plan.bypass {
        Some(text) => normalize_bypass(text)?,
        None => default_bypass(),
    });
    super::super::import::normalize_domains(plan)
}

pub fn probe(port: u16) -> String {
    let Some(mut curl) = curl() else {
        return "测试工具不可用".into();
    };
    let output = curl
        .args([
            "-q",
            "--silent",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "--write-out",
            "%{response_code}",
            "--max-time",
            "12",
            "--connect-timeout",
            "8",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--noproxy",
            "",
            "https://www.gstatic.com/generate_204",
        ])
        .output();
    match output {
        Ok(out) if out.status.success() && out.stdout == b"204" => "HTTPS 可达".into(),
        Ok(_) => "未收到 HTTPS 204".into(),
        Err(_) => "无法调用系统 curl".into(),
    }
}

// Do not return public IP addresses to the WebView or retain the trace response.
pub fn egress(port: u16) -> Option<std::net::IpAddr> {
    trace(port, None).map(|v| v.0)
}

pub fn trace(port: u16, region: Option<[u8; 2]>) -> Option<(std::net::IpAddr, bool)> {
    let output = curl()?
        .args([
            "-q",
            "--silent",
            "--fail",
            "--max-time",
            "8",
            "--max-filesize",
            "8192",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--noproxy",
            "",
            "https://www.cloudflare.com/cdn-cgi/trace",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let body = std::str::from_utf8(&output.stdout).ok()?;
    let ip = body
        .lines()
        .find_map(|line| line.strip_prefix("ip=")?.trim().parse().ok())?;
    Some((
        ip,
        region.is_none_or(|code| {
            body.lines().any(|line| {
                line.trim()
                    .strip_prefix("loc=")
                    .is_some_and(|s| s.as_bytes() == code)
            })
        }),
    ))
}
