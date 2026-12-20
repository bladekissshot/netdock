//! A bounded, in-memory transcript of the CLI's own output, separate from control events.
//! Only stdout/stderr reach this path. No profile, command arguments or stdin.
use regex::Regex;
use serde::Serialize;
use std::sync::{
    atomic::{AtomicU64, Ordering::SeqCst},
    LazyLock, Mutex,
};
use std::time::{SystemTime, UNIX_EPOCH};

const COUNT: usize = 512;
const WORDS: usize = 512;
pub const LONG: &str = "[超长行已省略]";

#[derive(Serialize)]
pub struct Line {
    time: u64,
    sequence: u64,
    stream: &'static str,
    message: String,
}

#[repr(C)]
struct Slot {
    sequence: AtomicU64,
    meta: AtomicU64,
    words: [AtomicU64; WORDS],
}

#[repr(C)]
pub struct Transcript {
    cursor: AtomicU64,
    cleared: AtomicU64,
    slots: [Slot; COUNT],
}

impl Transcript {
    // A single helper writes both streams. The UI reads whole committed slots only.
    pub fn append(&self, stderr: bool, message: &str) {
        static WRITER: Mutex<()> = Mutex::new(());
        let message = display_line(message);
        let Ok(_writer) = WRITER.lock() else { return };
        let seq = self.cursor.fetch_add(1, SeqCst).wrapping_add(1);
        let slot = &self.slots[seq as usize % COUNT];
        slot.sequence.store(0, SeqCst);
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        slot.meta.store(
            (ms << 16) | ((stderr as u64) << 15) | message.len() as u64,
            SeqCst,
        );
        for (word, bytes) in slot.words.iter().zip(message.as_bytes().chunks(8)) {
            let mut buf = [0; 8];
            buf[..bytes.len()].copy_from_slice(bytes);
            word.store(u64::from_le_bytes(buf), SeqCst);
        }
        slot.sequence.store(seq, SeqCst);
    }
    pub fn clear(&self) {
        let end = self.cursor.load(SeqCst);
        self.cleared.store(end, SeqCst);
        // A watermark leaves concurrent newer lines untouched.
    }
    pub fn lines(&self) -> Vec<Line> {
        let end = self.cursor.load(SeqCst);
        let start = self
            .cleared
            .load(SeqCst)
            .max(end.saturating_sub(COUNT as u64));
        let mut lines = Vec::new();
        for seq in (start..end).rev().map(|v| v + 1) {
            let slot = &self.slots[seq as usize % COUNT];
            if slot.sequence.load(SeqCst) != seq {
                continue;
            }
            let meta = slot.meta.load(SeqCst);
            let len = (meta & 0x7fff) as usize;
            if len == 0 || len > WORDS * 8 {
                continue;
            }
            let mut buf = Vec::with_capacity(len.next_multiple_of(8));
            for word in &slot.words[..len.div_ceil(8)] {
                buf.extend(word.load(SeqCst).to_le_bytes());
            }
            if slot.sequence.load(SeqCst) == seq {
                lines.push(Line {
                    sequence: seq,
                    time: meta >> 16,
                    stream: if meta & 0x8000 == 0 {
                        "stdout"
                    } else {
                        "stderr"
                    },
                    message: String::from_utf8_lossy(&buf[..len]).into_owned(),
                });
            }
        }
        lines
    }
}

// Do not mask addresses, URLs, paths or ordinary authentication diagnostics.
// Only skip explicit credential values if a CLI ever echoes them in verbose mode.
fn display_line(value: &str) -> &str {
    static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)\b(?:(?:(?:set-)?cookie|(?:proxy-)?authorization)\s*:\s*",
            r"|(?:cookie|password|passwd|otp|access_token|refresh_token)\s*=\s*)\S"
        ))
        .unwrap()
    });
    if value.len() > WORDS * 8 {
        LONG
    } else if CREDENTIAL.is_match(value) {
        "[认证字段已省略]"
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_network_details_and_error_text() {
        for line in [
            "Configured as 192.0.2.10, with SSL connected and DTLS connected",
            "POST https://vpn.example.invalid:4443/login",
            "  via 2001:db8::42 metric 10",
            "Failed to obtain WebVPN cookie",
            "Password:",
            "Password: POST https://vpn.example.invalid:4443/",
            "Connected to HTTPS on test.invalid",
        ] {
            assert_eq!(display_line(line), line);
        }
        for line in [
            "Set-Cookie: fixture",
            "Authorization: Bearer fixture",
            "password=fixture",
        ] {
            assert!(!display_line(line).contains("fixture"));
        }
        assert_eq!(display_line(&"x".repeat(4097)), LONG);
    }
}
