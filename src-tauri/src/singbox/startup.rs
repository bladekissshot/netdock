//! Desktop launch preferences and a point-in-time connectivity sample.
//! Keep the preference separate from the active plan: changing it should
//! neither restart the proxy nor save unrelated edits in the UI.
use super::{storage, Plan};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, OnceLock},
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const FILE: &str = "startup.json";

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Preference {
    pub auto_connect: bool,
}

impl Preference {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        if !path
            .try_exists()
            .map_err(|_| "无法检查 sing-box 启动设置")?
        {
            return Ok(Self::default());
        }
        storage::read(&path)
    }

    pub fn save(&mut self, dir: &Path, enabled: bool) -> Result<(), String> {
        let next = Self {
            auto_connect: enabled,
        };
        storage::save(&dir.join(FILE), &next)?;
        *self = next;
        Ok(())
    }

    pub fn plan(&self, saved: &Plan) -> Option<Plan> {
        self.auto_connect.then(|| Plan {
            system_proxy: true,
            clear_proxy: false,
            route_mode: "rule".into(),
            ..saved.clone()
        })
    }
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct Probe {
    pub ping: bool,
    pub https_ms: Option<u64>,
    pub at: u64,
}

pub(super) type Sample = Arc<OnceLock<Probe>>;

fn binary(name: &str) -> Option<Command> {
    let mut data = [0u16; 1024];
    // Windows returns the character count without the terminator on success.
    let n = unsafe { GetSystemDirectoryW(data.as_mut_ptr(), data.len() as u32) } as usize;
    if n == 0 || n >= data.len() {
        return None;
    }
    let mut cmd = Command::new(PathBuf::from(OsString::from_wide(&data[..n])).join(name));
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Some(cmd)
}

fn icmp_reply(success: bool, bytes: &[u8]) -> bool {
    // Windows ping can exit successfully for a destination-unreachable reply.
    success && bytes.windows(4).any(|b| b.eq_ignore_ascii_case(b"ttl="))
}

fn ping() -> bool {
    binary("ping.exe")
        .and_then(|mut cmd| {
            cmd.args(["-4", "-n", "1", "-w", "3000", "www.google.com"])
                .output()
                .ok()
        })
        .is_some_and(|r| icmp_reply(r.status.success(), &r.stdout))
}

fn https(port: u16) -> Option<u64> {
    let mut cmd = binary("curl.exe")?;
    let started = Instant::now();
    let r = cmd
        .args([
            "-q",
            "--silent",
            "--output",
            "NUL",
            "--write-out",
            "%{response_code}",
            "--max-time",
            "10",
            "--connect-timeout",
            "6",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--noproxy",
            "",
            "https://www.google.com/generate_204",
        ])
        .output()
        .ok()?;
    (r.status.success() && r.stdout == b"204").then(|| started.elapsed().as_millis() as u64)
}

pub(super) fn begin(port: u16) -> Sample {
    // Every launch and every retest gets its own result slot. A slow reply
    // cannot become the result for a later instance using the same port.
    let slot = Sample::default();
    let job = slot.clone();
    let run = thread::Builder::new()
        .name("singbox-google".into())
        .spawn(move || {
            let (ping, https_ms) = thread::scope(|scope| {
                let packet = scope.spawn(ping);
                let http = https(port);
                (packet.join().unwrap_or(false), http)
            });
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let _ = job.set(Probe { ping, https_ms, at });
        });
    if run.is_err() {
        let _ = slot.set(Probe::default());
    }
    slot
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_toggle_reuses_selection_and_resets_only_modes() {
        let dir = std::env::temp_dir().join(format!("netdock-startup-{}", uuid::Uuid::new_v4()));
        let saved = Plan {
            node: "selected".into(),
            isp: "hop".into(),
            route_mode: "direct".into(),
            clear_proxy: true,
            tun: true,
            codex_isp: true,
            bypass: Some("localhost".into()),
            port: 20808,
            isp_port: 20809,
            ..Default::default()
        };
        let mut prefs = Preference::load(&dir).unwrap();
        assert!(prefs.plan(&saved).is_none());
        prefs.save(&dir, true).unwrap();
        let active = Preference::load(&dir).unwrap().plan(&saved).unwrap();
        assert!(active.system_proxy && !active.clear_proxy && active.route_mode == "rule");
        assert!(
            active
                == Plan {
                    system_proxy: true,
                    clear_proxy: false,
                    route_mode: "rule".into(),
                    ..saved.clone()
                }
        );
        assert!(!active.accept_insecure && !dir.join(storage::PLAN).exists());
        prefs.save(&dir, false).unwrap();
        assert!(Preference::load(&dir).unwrap().plan(&saved).is_none());
        std::fs::remove_file(dir.join(FILE)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn icmp_unreachable_is_not_a_ping_reply() {
        assert!(icmp_reply(true, b"time=32ms TTL=52"));
        assert!(!icmp_reply(true, b"Destination host unreachable."));
        assert!(!icmp_reply(false, b"TTL=56"));
    }
}
