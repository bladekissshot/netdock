//! Session-local rings. Windows maps them into its helper, macOS owns them in the desktop.
//! The CLI transcript has its own ring, independent of event and control slots.
use super::diagnostics::{Event, Report};
use super::Result;
#[cfg(windows)]
use std::ptr::null;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    System::Memory::*,
};

const CAP: u64 = 128;
#[cfg(windows)]
const ERROR: &str = "无法打开本机会话诊断通道";
#[repr(C)]
struct Slot {
    sequence: AtomicU64,
    data: AtomicU64,
}
#[repr(C)]
pub struct Channel {
    owner: AtomicU64,
    stop: AtomicU64,
    permit: AtomicU64,
    retryable: AtomicU64,
    #[cfg(target_os = "macos")]
    reconnect: AtomicU64,
    failed_stop: AtomicU64,
    cursor: AtomicU64,
    slots: [Slot; CAP as usize],
    tunnel: AtomicU64,
    pub output: super::console::Transcript,
}

#[cfg(target_os = "macos")]
pub fn open() -> Result<&'static Channel> {
    static CHANNEL: OnceLock<Box<Channel>> = OnceLock::new();
    // Only atomic integers and fixed arrays. Allocate the 2 MiB ring directly on the heap.
    Ok(CHANNEL.get_or_init(|| unsafe { Box::<Channel>::new_zeroed().assume_init() }))
}

#[cfg(windows)]
// Each process keeps one mapped view until exit. Windows releases the section when
// the last process exits. No file is opened in a user-controlled directory by the helper.
pub fn open() -> Result<&'static Channel> {
    static CHANNEL: OnceLock<Result<&'static Channel>> = OnceLock::new();
    *CHANNEL.get_or_init(|| {
        #[cfg(not(test))]
        let name = "Local\\NetDock.OpenConnect.Diagnostics.v3".to_owned();
        #[cfg(test)]
        let name = format!(
            "Local\\NetDock.Test.{}",
            std::env::var("ND_TEST_CHANNEL").unwrap_or_else(|_| std::process::id().to_string())
        );
        let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: Windows zero-initializes the aligned shared region, and Channel contains
        // only fixed-size atomic integers (all bit patterns valid). No mutable references.
        unsafe {
            let size = size_of::<Channel>();
            let section = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                size as u32,
                name.as_ptr(),
            );
            if section.is_null() {
                return Err(ERROR);
            }
            let view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, size);
            if view.Value.is_null() {
                CloseHandle(section);
                return Err(ERROR);
            }
            // Keep the named handle as well as its view for the process lifetime:
            // a companion process must be able to open the same name later.
            Ok(&*view.Value.cast::<Channel>())
        }
    })
}

impl Channel {
    pub fn push(&self, event: Event) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let seq = self.cursor.fetch_add(1, SeqCst).wrapping_add(1);
        let slot = &self.slots[(seq % CAP) as usize];
        slot.sequence.store(0, SeqCst);
        slot.data.store((timestamp << 8) | event as u64, SeqCst);
        slot.sequence.store(seq, SeqCst);
    }
    pub fn configured(&self, id: u64) -> bool {
        self.tunnel.load(SeqCst) == id && self.current() == Some(id)
    }
    pub fn current(&self) -> Option<u64> {
        let value = self.owner.load(SeqCst);
        (value != 0).then_some(value)
    }
    pub fn permit(&self, id: u64) {
        self.permit.store(id, SeqCst);
    }
    pub fn revoke(&self, id: u64) {
        let _ = self.permit.compare_exchange(id, 0, SeqCst, SeqCst);
    }
    pub fn allowed(&self, id: u64) -> bool {
        id != 0 && self.permit.load(SeqCst) == id
    }
    #[cfg(target_os = "macos")]
    pub fn request_reconnect(&self, id: u64) {
        self.reconnect.store(id, SeqCst);
    }
    #[cfg(target_os = "macos")]
    pub fn take_reconnect(&self, id: u64) -> bool {
        self.reconnect
            .compare_exchange(id, 0, SeqCst, SeqCst)
            .is_ok()
    }
    pub fn recoverable(&self, id: u64) -> bool {
        self.retryable.load(SeqCst) == id
    }
    pub fn stop_failed(&self, id: u64) -> bool {
        self.failed_stop.load(SeqCst) == id
    }
    pub fn clear_stale(&self, id: u64) {
        let _ = self.owner.compare_exchange(id, 0, SeqCst, SeqCst);
        let _ = self.stop.compare_exchange(id, 0, SeqCst, SeqCst);
    }
    pub fn report(&self) -> Report {
        let cursor = self.cursor.load(SeqCst);
        let owner = self.owner.load(SeqCst);
        let mut entries = Vec::new();
        for seq in (cursor.saturating_sub(CAP)..cursor).rev().map(|n| n + 1) {
            let slot = &self.slots[(seq % CAP) as usize];
            if slot.sequence.load(SeqCst) != seq {
                continue;
            }
            let data = slot.data.load(SeqCst);
            if slot.sequence.load(SeqCst) != seq {
                continue;
            }
            if let Some(event) = Event::decode(data as u8) {
                entries.push(event.entry(data >> 8, seq));
            }
        }
        Report {
            entries,
            session: (owner != 0).then(|| owner.to_string()),
            ..Default::default()
        }
    }
    pub fn cleared(&self) {
        for slot in &self.slots {
            slot.sequence.store(0, SeqCst);
        }
    }
    pub fn begin(&self, id: u64) -> Result<Session<'_>> {
        if !self.allowed(id) {
            return Err("启动许可已撤销");
        }
        self.owner
            .compare_exchange(0, id, SeqCst, SeqCst)
            .map_err(|_| "已有活动会话")?;
        self.tunnel.store(0, SeqCst);
        self.retryable.store(0, SeqCst);
        self.failed_stop.store(0, SeqCst);
        Ok(Session { id, channel: self })
    }
    pub fn stop(&self, expected: &str) -> Result<()> {
        let id = self.owner.load(SeqCst);
        if id == 0 || expected != id.to_string() {
            return Err("后台会话已变化，请重新核对");
        }
        self.failed_stop.store(0, SeqCst);
        self.stop.store(id, SeqCst);
        Ok(())
    }
}

pub struct Session<'a> {
    id: u64,
    channel: &'a Channel,
}
impl Session<'_> {
    pub fn configured(&self) {
        self.channel.tunnel.store(self.id, SeqCst);
    }
    pub fn network_loss(&self) {
        self.channel.retryable.store(self.id, SeqCst);
    }
    pub fn stop_failed(&self) {
        self.channel.failed_stop.store(self.id, SeqCst);
    }
    pub fn stopping(&self) -> bool {
        self.channel.stop.load(SeqCst) == self.id || !self.channel.allowed(self.id)
    }
    pub fn take_stop(&self) -> bool {
        self.channel
            .stop
            .compare_exchange(self.id, 0, SeqCst, SeqCst)
            .is_ok()
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.channel.revoke(self.id);
        let _ = self
            .channel
            .stop
            .compare_exchange(self.id, 0, SeqCst, SeqCst);
        let _ = self
            .channel
            .owner
            .compare_exchange(self.id, 0, SeqCst, SeqCst);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn bounded_history_and_session_scoped_stop() {
        let channel = open().unwrap();
        if std::env::var_os("ND_TEST_CHANNEL").is_some() {
            let report = channel.report();
            let id = report.session.unwrap();
            assert_eq!(report.entries.len(), 1);
            channel.push(Event::Tunnel);
            channel.output.append(false, "Configured as 192.0.2.1");
            channel.output.append(true, "Test error");
            channel.stop(&id).unwrap();
            return;
        }
        assert!(channel.stop("0").is_err());
        channel.permit(1);
        let first = channel.begin(1).unwrap();
        assert!(channel.begin(1).is_err());
        channel.push(Event::Started);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "oc::channel::tests::bounded_history_and_session_scoped_stop",
            ])
            .env("ND_TEST_CHANNEL", std::process::id().to_string())
            .output()
            .unwrap();
        assert!(child.status.success());
        assert!(first.take_stop());
        assert_eq!(channel.report().entries.len(), 2);
        let lines = serde_json::to_value(channel.output.lines()).unwrap();
        assert_eq!(lines[0]["stream"], "stderr");
        assert_eq!(lines[1]["message"], "Configured as 192.0.2.1");
        first.configured();
        assert!(channel.configured(1));
        let old = channel.report().session.unwrap();
        drop(first);
        channel.permit(2);
        channel.revoke(1);
        assert!(channel.allowed(2));
        assert!(channel.begin(1).is_err());
        let current = channel.begin(2).unwrap();
        assert!(!channel.configured(2));
        assert!(channel.stop(&old).is_err());
        assert!(!current.take_stop());
        channel.stop(&channel.report().session.unwrap()).unwrap();
        assert!(current.take_stop());
        assert!(!current.take_stop());
        for _ in 0..CAP + 7 {
            channel.push(Event::Started);
        }
        let data = channel.report();
        assert_eq!(data.entries.len(), CAP as usize);
        assert!(data
            .entries
            .windows(2)
            .all(|pair| pair[0].sequence == pair[1].sequence + 1));
        channel.cleared();
        assert!(channel.report().entries.is_empty());
        assert_eq!(channel.output.lines().len(), 2);
        channel.output.clear();
        assert!(channel.output.lines().is_empty());
        for n in 0..514 {
            channel.output.append(true, &format!("路由 {n}"));
        }
        let lines = serde_json::to_value(channel.output.lines()).unwrap();
        assert_eq!(lines.as_array().unwrap().len(), 512);
        assert_eq!(lines[0]["message"], "路由 513");
        assert_eq!(lines[511]["message"], "路由 2");
        channel.revoke(2);
        assert!(current.stopping());
        drop(current);
        assert!(channel.report().session.is_none());
    }
}
