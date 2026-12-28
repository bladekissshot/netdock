//! Desired policy is durable; pause, backoff and shutdown belong to one desktop run.
use super::Instance;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Policy {
    #[default]
    Manual,
    OnStart,
    Maintain,
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    #[default]
    Checking,
    Idle,
    External,
    Starting,
    Managed,
    Paused,
    Backoff,
    Blocked,
    Stopping,
    StopFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Wait,
    Launch,
    Stop(u64),
}

#[derive(Default)]
pub struct Reconciler {
    pub policy: Policy,
    pub phase: Phase,
    pub owned: Option<u64>,
    pub desired: bool,
    pub suspended: bool,
    retry_at: Option<Instant>,
    retries: usize,
    started: Option<Instant>,
}

impl Reconciler {
    pub fn configure(&mut self, policy: Policy, startup: bool) {
        self.policy = policy;
        self.desired = self.owned.is_some()
            || policy == Policy::Maintain
            || (startup && policy == Policy::OnStart);
        self.suspended = false;
        self.retry_at = None;
        self.retries = 0;
        self.phase = if self.owned.is_some() {
            Phase::Managed
        } else {
            Phase::Idle
        };
    }

    pub fn launched(&mut self, id: u64, now: Instant) {
        self.owned = Some(id);
        self.suspended = false;
        self.desired = true;
        self.started = Some(now);
        self.phase = Phase::Managed;
        self.retry_at = None;
    }

    pub fn pause(&mut self) {
        self.desired = false;
        self.suspended = true;
        self.retry_at = None;
        self.phase = Phase::Paused;
    }

    pub fn block(&mut self) {
        self.desired = false;
        self.suspended = true;
        self.retry_at = None;
        self.phase = Phase::Blocked;
    }

    // Do not lose the requested state while a dependency is unavailable.
    fn retry(&mut self, now: Instant) {
        let delays = [10, 30, 120];
        if !cfg!(target_os = "macos") && self.retries >= delays.len() {
            self.block();
            return;
        }
        self.phase = Phase::Backoff;
        let delay = delays[self.retries.min(delays.len() - 1)];
        self.retry_at = Some(now + Duration::from_secs(delay));
        self.retries = self.retries.saturating_add(1);
    }

    pub fn launch_failed(&mut self, now: Instant) {
        if cfg!(target_os = "macos")
            && self.desired
            && self.policy == Policy::Maintain
            && self.owned.is_none()
            && !self.suspended
        {
            self.retry(now);
        } else {
            self.block();
        }
    }

    pub fn observe(
        &mut self,
        now: Instant,
        actual: Instance,
        session: Option<u64>,
        recoverable: bool,
    ) -> Action {
        if let Some(id) = self.owned {
            if session == Some(id) {
                if !self.desired {
                    if matches!(self.phase, Phase::Stopping | Phase::StopFailed) {
                        return Action::Wait;
                    }
                    self.phase = Phase::Stopping;
                    return Action::Stop(id);
                }
                self.phase = Phase::Managed;
                return Action::Wait;
            }
            self.owned = None;
            if self.desired && self.policy == Policy::Maintain {
                if self
                    .started
                    .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(300))
                {
                    self.retries = 0;
                }
                if recoverable && actual == Instance::Idle && session.is_none() {
                    self.retry(now);
                } else {
                    self.block();
                }
            } else {
                self.desired = false;
                self.phase = if self.suspended {
                    Phase::Paused
                } else {
                    Phase::Idle
                };
            }
        }
        if session.is_some() || actual != Instance::Idle {
            // On Mac a terminal VPN can coexist with a saved maintain policy.
            // Wait for it to exit, without claiming ownership or starting a second CLI.
            if self.desired && !(cfg!(target_os = "macos") && self.policy == Policy::Maintain) {
                self.block();
            }
            self.phase = if actual == Instance::Unknown {
                Phase::Blocked
            } else {
                Phase::External
            };
            return Action::Wait;
        }
        if !self.desired {
            if self.phase == Phase::External {
                self.phase = if self.suspended {
                    Phase::Paused
                } else {
                    Phase::Idle
                };
            }
            return Action::Wait;
        }
        if self.retry_at.is_some_and(|deadline| now < deadline) {
            self.phase = Phase::Backoff;
            return Action::Wait;
        }
        if self.phase == Phase::Starting {
            return Action::Wait;
        }
        self.retry_at = None;
        self.phase = Phase::Starting;
        Action::Launch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idempotent_launch_and_explicit_pause() {
        let now = Instant::now();
        let mut r = Reconciler::default();
        r.configure(Policy::Maintain, false);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Launch);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Wait);
        r.launched(12, now);
        r.pause();
        assert_eq!(
            r.observe(now, Instance::Cli, Some(12), false),
            Action::Stop(12)
        );
        assert_eq!(r.observe(now, Instance::Cli, Some(12), false), Action::Wait);
        assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Wait);
        assert_eq!(r.phase, Phase::Paused);
        assert_eq!(r.policy, Policy::Maintain);
    }
    #[test]
    fn external_or_unknown_never_gets_adopted_or_stopped() {
        for observed in [
            Instance::Gui,
            Instance::Both,
            Instance::Unknown,
            Instance::Cli,
        ] {
            let mut r = Reconciler::default();
            r.configure(Policy::Maintain, true);
            assert_eq!(
                r.observe(Instant::now(), observed, None, false),
                Action::Wait
            );
            assert_eq!(
                r.observe(Instant::now(), Instance::Idle, None, false),
                if cfg!(target_os = "macos") {
                    Action::Launch
                } else {
                    Action::Wait
                }
            );
            assert_eq!(r.owned, None);
        }
    }
    #[test]
    fn pausing_or_changing_policy_during_backoff_cancels_pending_action() {
        for policy in [None, Some(Policy::Manual), Some(Policy::OnStart)] {
            let now = Instant::now();
            let mut r = Reconciler::default();
            r.configure(Policy::Maintain, true);
            r.launched(5, now);
            assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Wait);
            assert_eq!(r.phase, Phase::Backoff);
            if let Some(p) = policy {
                r.configure(p, false)
            } else {
                r.pause()
            }
            assert_eq!(
                r.observe(now + Duration::from_secs(360), Instance::Idle, None, true),
                Action::Wait
            );
            assert!(!r.desired);
        }
    }

    #[test]
    fn startup_only_is_not_a_redial_policy() {
        let mut r = Reconciler::default();
        r.configure(Policy::OnStart, false);
        let now = Instant::now();
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Wait);
        r.configure(Policy::OnStart, true);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Launch);
        r.launched(7, now);
        assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Wait);
        assert!(!r.desired);
    }
    #[test]
    fn transient_loss_backs_off_and_unsafe_loss_stops() {
        let mut r = Reconciler::default();
        let mut now = Instant::now();
        r.configure(Policy::Maintain, true);
        for delay in [10, 30, 120] {
            r.launched(1, now);
            assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Wait);
            now += Duration::from_secs(delay);
            assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Launch);
        }
        r.launched(2, now);
        assert_eq!(r.observe(now, Instance::Idle, None, true), Action::Wait);
        if cfg!(target_os = "macos") {
            assert_eq!(r.phase, Phase::Backoff);
            assert_eq!(
                r.observe(now + Duration::from_secs(120), Instance::Idle, None, false),
                Action::Launch
            );
        } else {
            assert_eq!(r.phase, Phase::Blocked);
        }
        r.configure(Policy::Maintain, true);
        r.launched(3, now);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Wait);
        assert_eq!(r.phase, Phase::Blocked);
    }

    #[test]
    fn service_unavailable_at_login_respects_policy_and_explicit_stop() {
        let now = Instant::now();
        let mut r = Reconciler::default();
        r.configure(Policy::Maintain, true);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Launch);
        r.launch_failed(now);
        assert_eq!(r.observe(now, Instance::Idle, None, false), Action::Wait);
        let next = r.observe(now + Duration::from_secs(15), Instance::Idle, None, false);
        assert_eq!(
            next,
            if cfg!(target_os = "macos") {
                Action::Launch
            } else {
                Action::Wait
            }
        );
        r.pause();
        assert_eq!(
            r.observe(now + Duration::from_secs(90), Instance::Idle, None, false),
            Action::Wait
        );
    }
}
