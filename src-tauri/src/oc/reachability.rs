//! One passive cache per desktop. Only the resident controller schedules network I/O.
//! Endpoints are private machine settings, never bundled into the app or returned via IPC.
use super::{channel::Channel, diagnostics::Event};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use std::{ffi::OsString, os::windows::ffi::OsStringExt};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, process::Command, task::JoinSet, time::timeout};
#[cfg(windows)]
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const INITIALIZATION: Duration = Duration::from_secs(10);
const PERIOD: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 60 } else { 300 });
const DEADLINE: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 25 } else { 60 });

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Targets {
    ping: [String; 2],
    https: String,
}

impl Targets {
    fn load(dir: &Path) -> Option<Self> {
        let path = dir.join("intranet.local.json");
        if std::fs::metadata(&path).ok()?.len() > 2048 {
            return None;
        }
        let value: Self = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let valid = value.ping.iter().all(|host| valid_host(host)) && valid_host(&value.https);
        valid.then_some(value)
    }
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(target_os = "macos")]
async fn ping(host: String) -> bool {
    Command::new("/sbin/ping")
        .args(["-n", "-c", "1", "-W", "60000", &host])
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .output()
        .await
        .is_ok_and(|r| r.status.success())
}

#[cfg(windows)]
async fn ping(host: String) -> bool {
    let mut system = [0u16; 260];
    // SAFETY: the buffer length is provided in UTF-16 code units.
    let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if n == 0 || n >= system.len() {
        return false;
    }
    let binary = PathBuf::from(OsString::from_wide(&system[..n])).join("ping.exe");
    let result = Command::new(binary)
        .args(["-4", "-n", "1", "-w", "60000", &host])
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .output()
        .await;
    // Windows may return exit code 0 for an ICMP destination-unreachable response.
    result.is_ok_and(|r| {
        r.status.success() && r.stdout.windows(4).any(|s| s.eq_ignore_ascii_case(b"TTL="))
    })
}

async fn first_success(mut attempts: JoinSet<bool>, limit: Duration) -> bool {
    timeout(limit, async {
        while let Some(value) = attempts.join_next().await {
            if matches!(value, Ok(true)) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
    // Dropping the set cancels remaining tasks, including child ping processes.
}

async fn probe(targets: Targets) -> bool {
    let mut attempts = JoinSet::new();
    for host in targets.ping {
        attempts.spawn(ping(host));
    }
    attempts.spawn(async move {
        TcpStream::connect((targets.https.as_str(), 443))
            .await
            .is_ok()
    });
    first_success(attempts, DEADLINE).await
}

// A just-created interface can be up before Windows has installed DNS and routes.
// Only the initial round gets one delayed confirmation, never a second 60s budget.
async fn verify_round<F, Fut>(
    first: bool,
    delay: Duration,
    limit: Duration,
    attempt: F,
    retry: impl FnOnce(),
) -> bool
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    timeout(limit, async {
        if !first {
            return attempt().await;
        }
        // Reserve time for a second attempt if the first probes hang during startup.
        if timeout(limit / 3, attempt()).await.unwrap_or(false) {
            return true;
        }
        retry();
        tokio::time::sleep(delay).await;
        attempt().await
    })
    .await
    .unwrap_or(false)
}

#[derive(Default, Copy, Clone, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    #[default]
    Unknown,
    Initializing,
    Checking,
    Connected,
    Unreachable,
    Unconfigured,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ready {
    Adapter,
    Tunnel,
}

#[derive(Default)]
struct Cache {
    identity: Option<(u32, Option<u64>)>,
    ready_since: Option<(Instant, Ready)>,
    started: Option<Instant>,
    status: Status,
    task: Option<tauri::async_runtime::JoinHandle<()>>,
    #[cfg(target_os = "macos")]
    wake: u32,
}
impl Cache {
    fn due(
        &mut self,
        identity: Option<(u32, Option<u64>)>,
        now: Instant,
        readiness: impl FnOnce(u64) -> Option<Ready>,
    ) -> bool {
        if identity != self.identity {
            if let Some(task) = self.task.take() {
                task.abort();
            }
            *self = Self {
                identity,
                ..Self::default()
            };
        }
        if identity.is_none() || self.started.is_some_and(|t| now.duration_since(t) < PERIOD) {
            return false;
        }
        if let Some((_, Some(id))) = identity.filter(|_| self.started.is_none()) {
            self.status = Status::Initializing;
            // Some quiet clients omit the tunnel line. Fall back to the active adapter,
            // but restart the grace period if the CLI confirms configuration later.
            let Some(confirmed) = readiness(id) else {
                self.ready_since = None;
                return false;
            };
            let (since, previous) = self.ready_since.get_or_insert((now, confirmed));
            if *previous != confirmed {
                *since = now;
                *previous = confirmed;
            }
            if now.duration_since(*since) < INITIALIZATION {
                return false;
            }
        }
        self.started = Some(now);
        self.status = Status::Checking;
        true
    }
    fn finish(&mut self, started: Instant, status: Status) {
        if self.started == Some(started) {
            self.status = status;
        }
    }
}

#[derive(Default, Clone)]
pub struct Monitor(Arc<Mutex<Cache>>);
impl Monitor {
    pub fn status(&self, session: Option<u64>) -> Status {
        let Ok(cache) = self.0.lock() else {
            return Status::Unknown;
        };
        if session != cache.identity.and_then(|(_, id)| id) {
            return if session.is_some() {
                Status::Initializing
            } else {
                Status::Unknown
            };
        }
        if cache
            .started
            .is_some_and(|t| t.elapsed() > PERIOD + DEADLINE)
        {
            return Status::Unknown;
        }
        cache.status
    }
    pub fn observe(
        &self,
        identity: Option<(u32, Option<u64>)>,
        dir: Option<PathBuf>,
        bus: &'static Channel,
    ) {
        let now = Instant::now();
        let Ok(mut cache) = self.0.lock() else {
            return;
        };
        #[cfg(target_os = "macos")]
        {
            let wake = crate::macos::wake_generation();
            if cache.wake != wake {
                if let Some(task) = cache.task.take() {
                    task.abort();
                }
                *cache = Cache {
                    wake,
                    identity,
                    ..Cache::default()
                };
            }
        }
        let first = cache.identity != identity || cache.started.is_none();
        if !cache.due(identity, now, |id| {
            if bus.configured(id) {
                Some(Ready::Tunnel)
            } else {
                (crate::network::vpn_active() == Some(true)).then_some(Ready::Adapter)
            }
        }) {
            return;
        }
        let Some(targets) = dir.and_then(|path| Targets::load(&path)) else {
            cache.finish(now, Status::Unconfigured);
            bus.push(Event::ProbeConfig);
            return;
        };
        let state = Arc::downgrade(&self.0);
        bus.push(Event::ProbeStarted);
        cache.task = Some(tauri::async_runtime::spawn(async move {
            let remaining = DEADLINE.saturating_sub(now.elapsed());
            let result = if verify_round(
                first,
                Duration::from_secs(8),
                remaining,
                || probe(targets.clone()),
                || bus.push(Event::ProbeRetry),
            )
            .await
            {
                Status::Connected
            } else {
                Status::Unreachable
            };
            if let Some(state) = state.upgrade() {
                if let Ok(mut current) = state.lock() {
                    if current.started == Some(now) {
                        current.finish(now, result);
                        bus.push(if result == Status::Connected {
                            Event::ProbeOk
                        } else {
                            Event::ProbeFailed
                        });
                    }
                }
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_once_per_period_and_discards_old_results() {
        let start = Instant::now();
        let mut cache = Cache::default();
        let cli = Some((5, None));
        assert!(!cache.due(None, start, |_| unreachable!()));
        assert!(cache.due(cli, start, |_| unreachable!()));
        cache.finish(start, Status::Connected);
        for second in 1..PERIOD.as_secs() {
            assert!(!cache.due(cli, start + Duration::from_secs(second), |_| unreachable!()));
        }
        assert_eq!(cache.status, Status::Connected);
        assert!(cache.due(cli, start + PERIOD, |_| unreachable!()));
        assert_eq!(cache.status, Status::Checking);
        assert!(!cache.due(None, start + PERIOD, |_| unreachable!()));
        cache.finish(start + PERIOD, Status::Connected);
        assert_eq!(cache.status, Status::Unknown);
        assert!(!cache.due(Some((6, Some(22))), start + PERIOD + DEADLINE, |_| None));
        assert_eq!(cache.status, Status::Initializing);
    }
    #[test]
    fn first_managed_check_waits_for_tunnel_then_ten_seconds() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut cache = Cache::default();
        let cli = Some((5, Some(20)));
        assert!(!cache.due(cli, start, |_| None));
        assert!(!cache.due(cli, at(60), |_| Some(Ready::Adapter)));
        assert!(!cache.due(cli, at(68), |_| Some(Ready::Tunnel)));
        assert!(!cache.due(cli, at(77), |_| Some(Ready::Tunnel)));
        assert_eq!(cache.status, Status::Initializing);
        assert!(cache.due(cli, at(78), |_| Some(Ready::Tunnel)));
        assert_eq!(cache.status, Status::Checking);
        assert!(!cache.due(cli, at(77) + PERIOD, |_| unreachable!()));
        assert!(cache.due(cli, at(78) + PERIOD, |_| unreachable!()));
        let quiet = Some((6, Some(21)));
        assert!(!cache.due(quiet, at(380), |_| Some(Ready::Adapter)));
        assert!(cache.due(quiet, at(390), |_| Some(Ready::Adapter)));
    }
    #[test]
    fn first_round_recovers_when_network_is_not_ready_yet() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        tauri::async_runtime::block_on(async {
            let attempts = AtomicUsize::new(0);
            let ok = verify_round(
                true,
                Duration::from_millis(5),
                Duration::from_secs(1),
                || async { attempts.fetch_add(1, Ordering::SeqCst) > 0 },
                || {},
            )
            .await;
            assert!(ok);
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn periodic_rounds_and_successes_do_not_retry() {
        tauri::async_runtime::block_on(async {
            for (first, ok) in [(false, false), (false, true), (true, true)] {
                assert_eq!(
                    verify_round(
                        first,
                        Duration::ZERO,
                        DEADLINE,
                        || async { ok },
                        || panic!()
                    )
                    .await,
                    ok
                );
            }
            let limit = Duration::from_millis(30);
            assert!(
                !verify_round(
                    true,
                    Duration::from_secs(1),
                    limit,
                    || async { false },
                    || {}
                )
                .await
            );
        });
    }

    #[test]
    fn single_success_wins_and_time_budget_is_shared() {
        tauri::async_runtime::block_on(async {
            let mut attempts = JoinSet::new();
            attempts.spawn(std::future::pending());
            attempts.spawn(async { false });
            attempts.spawn(async { true });
            assert!(first_success(attempts, Duration::from_secs(1)).await);
            let mut failed = JoinSet::new();
            failed.spawn(async { false });
            failed.spawn(async { false });
            assert!(!first_success(failed, DEADLINE).await);
            let mut pending = JoinSet::new();
            pending.spawn(std::future::pending());
            assert!(!first_success(pending, Duration::from_millis(10)).await);
        });
    }
    #[test]
    fn accepts_only_host_names_or_ipv4() {
        for name in ["example.invalid", "internal-test", "192.0.2.1"] {
            assert!(valid_host(name));
        }
        for bad in ["-t", "a b", "a/b", "user@host", "a..b", "host:80", ""] {
            assert!(!valid_host(bad));
        }
    }
    #[test]
    #[ignore = "one real reachability check of this user's configured targets"]
    fn local_targets_are_reachable() {
        let dir =
            PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("app.netdock.desktop");
        let targets = Targets::load(&dir).expect("missing local targets");
        assert!(tauri::async_runtime::block_on(probe(targets)));
    }
}
