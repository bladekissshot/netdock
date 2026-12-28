//! The elevated helper owns one CLI and monitors its original desktop process.
use super::{
    channel,
    diagnostics::{challenge, classify, Event},
    vault, Record, Result,
};
use std::{
    io::{Read, Write},
    sync::mpsc::{self, SyncSender},
    time::{Duration, Instant},
};
#[cfg(windows)]
use std::{
    os::windows::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
};
#[cfg(windows)]
use windows_sys::Win32::System::{Console::*, Threading::CREATE_NO_WINDOW};
use zeroize::Zeroizing;

const FAILED: &str = "后台客户端启动失败";
const INPUT_LIMIT: Duration = Duration::from_secs(90);

#[cfg(windows)]
fn hidden(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

// There is no attach-to-existing-PID command. Only use the live Child returned by
// our own spawn. Never send Ctrl+C to a shared console or an unrelated process.
#[cfg(windows)]
fn cancel(child: &mut Child) -> bool {
    if !matches!(child.try_wait(), Ok(None)) {
        return false;
    }
    // SAFETY: this runs in the windowless helper, not the desktop process. The
    // attachment is local to the helper and always released before returning.
    unsafe {
        if AttachConsole(child.id()) == 0 {
            return false;
        }
        let mut members = [0u32; 3];
        let count = GetConsoleProcessList(members.as_mut_ptr(), members.len() as u32);
        let sent = count == 2
            && members.contains(&child.id())
            && members.contains(&std::process::id())
            && SetConsoleCtrlHandler(None, 1) != 0
            && GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) != 0;
        FreeConsole();
        sent
    }
}

// OpenConnect's Windows build converts redirected output to the console code page.
#[cfg(windows)]
fn decode(line: &[u8]) -> std::borrow::Cow<'_, str> {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP, MB_ERR_INVALID_CHARS};
    if let Ok(text) = std::str::from_utf8(line) {
        return text.into();
    }
    let mut wide = Zeroizing::new(vec![0u16; line.len()]);
    // SAFETY: input is bounded at 4096 bytes. Both buffer sizes come from the slices.
    let count = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            MB_ERR_INVALID_CHARS,
            line.as_ptr(),
            line.len() as i32,
            wide.as_mut_ptr(),
            wide.len() as i32,
        )
    };
    if count > 0 {
        String::from_utf16_lossy(&wide[..count as usize]).into()
    } else {
        "[无法解码的输出]".into()
    }
}

#[cfg(target_os = "macos")]
fn decode(line: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(line)
}

#[cfg(target_os = "macos")]
fn cancel(child: &mut crate::macos::Host) -> bool {
    child.signal()
}

fn drain(mut stream: impl Read, send: SyncSender<Event>, prompts: bool, output: impl Fn(&str)) {
    let emit = |line: &[u8], long: bool| {
        if long {
            output(super::console::LONG);
            return;
        }
        if line.is_empty() {
            return;
        }
        let text = decode(line);
        if let Some(event) = classify(&text) {
            let _ = send.send(event);
        }
        output(&text);
    };
    let mut buffer = Zeroizing::new([0u8; 2048]);
    let mut line = Zeroizing::new(Vec::with_capacity(4096));
    let mut long = false;
    let mut prompted = false;
    loop {
        let n = match stream.read(&mut buffer[..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &buffer[..n] {
            if matches!(b, b'\n' | b'\r') {
                emit(&line, long);
                line.fill(0);
                line.clear();
                long = false;
            } else if line.len() < 4096 {
                line.push(b);
            } else {
                long = true;
            }
        }
        // OpenConnect flushes prompts without a trailing newline.
        if prompts && !prompted && !long && line.len() <= 128 && challenge(&decode(&line)) {
            prompted = true;
            let _ = send.send(Event::Challenge);
        }
    }
    emit(&line, long);
}

pub fn run(
    #[cfg(windows)] exe: &Path,
    record: Record,
    interactive: bool,
    parent: &super::platform::Parent,
    launch_id: u64,
) -> Result<()> {
    let bus = channel::open()?;
    #[cfg(windows)]
    let args = record.arguments(interactive)?;
    #[cfg(target_os = "macos")]
    let payload = super::macos::payload(&record)?;
    let account = record.validate_account()?;
    let mut password = Zeroizing::new(if interactive {
        String::new()
    } else {
        account.password.clone()
    });
    let username = account.username.clone();
    let target = record.plan.target.clone();
    let revision = record.revision.clone();
    drop(record);
    if interactive {
        if !parent.alive() || !bus.allowed(launch_id) {
            return Err(FAILED);
        }
        let prompt_started = Instant::now();
        bus.push(Event::Password);
        let (tx, rx) = mpsc::sync_channel(1);
        let login = (target.clone(), username.clone());
        std::thread::spawn(move || {
            let _ = tx.send(vault::prompt_once(&login.0, &login.1, false));
        });
        let answer = loop {
            if !parent.alive() || !bus.allowed(launch_id) || prompt_started.elapsed() >= INPUT_LIMIT
            {
                bus.push(Event::Cancelled);
                return Err(FAILED);
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(value) => break value.inspect_err(|_| bus.push(Event::Cancelled))?,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err(FAILED),
            }
        };
        if prompt_started.elapsed() >= INPUT_LIMIT {
            bus.push(Event::Timeout);
            return Err(FAILED);
        }
        answer
            .validate_password()
            .inspect_err(|_| bus.push(Event::InputFailed))?;
        password = Zeroizing::new(answer.password.clone());
    }
    // A prompt can outlive the plan that requested it.
    if interactive || cfg!(windows) {
        let current = vault::profile()?.ok_or(super::CHANGED)?;
        super::check_revision(Some(&current), Some(&revision))?;
        #[cfg(windows)]
        if super::platform::fingerprint()? != current.fingerprint {
            return Err(super::CHANGED);
        }
    }
    #[cfg(windows)]
    super::require_idle(super::platform::running())?;
    if !parent.alive() || !bus.allowed(launch_id) {
        return Err(FAILED);
    }
    // Do not propagate a launcher/test harness's inherited ignore-Ctrl+C attribute.
    #[cfg(windows)]
    unsafe {
        SetConsoleCtrlHandler(None, 0);
    }
    #[cfg(target_os = "macos")]
    let mut child = crate::macos::Host::start(&payload, crate::macos::Job::OpenConnect(launch_id))?;
    #[cfg(windows)]
    let mut child = hidden(exe)
        .current_dir(exe.parent().ok_or(FAILED)?)
        .args(args)
        .env("LC_ALL", "C")
        .spawn()
        .map_err(|_| {
            bus.push(Event::Failed);
            FAILED
        })?;
    // Acknowledge only a successful spawn, and stop an in-flight child immediately
    // if the launch authorization was revoked during process creation.
    let session = match bus.begin(launch_id) {
        Ok(session) => session,
        Err(error) => {
            drop(child.stdin.take());
            while matches!(child.try_wait(), Ok(None)) {
                let _ = cancel(&mut child);
                std::thread::sleep(Duration::from_millis(500));
            }
            return Err(error);
        }
    };
    bus.push(Event::Started);
    let mut input = child.stdin.take().ok_or(FAILED)?;
    let stderr = child.stderr.take().ok_or(FAILED)?;
    let stdout = child.stdout.take().ok_or(FAILED)?;
    let (tx, rx) = mpsc::sync_channel(128);
    let progress = tx.clone();
    std::thread::spawn(move || {
        drain(stdout, progress, false, |line| {
            bus.output.append(false, line)
        })
    });
    std::thread::spawn(move || drain(stderr, tx, true, |line| bus.output.append(true, line)));
    let written = if parent.alive() && !session.stopping() {
        input
            .write_all(password.as_bytes())
            .and_then(|_| input.write_all(b"\n"))
    } else {
        Err(std::io::ErrorKind::Interrupted.into())
    };
    drop(password);
    let mut pending = if (interactive || cfg!(target_os = "macos")) && written.is_ok() {
        Some(input)
    } else {
        drop(input);
        None
    };
    if written.is_err() {
        bus.push(Event::InputFailed);
    }
    let started = Instant::now();
    let mut stopping = None;
    let mut requested = false;
    let mut established = false;
    let mut unsafe_retry = written.is_err();
    let mut transport_loss = false;
    let mut lost_parent = false;
    let mut retry_stop = Instant::now();
    loop {
        if let Ok(status) = child.try_wait() {
            if let Some(code) = status {
                drop(pending.take());
                // Allow both pipe readers to publish the last error before exit.
                while let Ok(event) = rx.recv_timeout(Duration::from_millis(150)) {
                    unsafe_retry |= event.blocks_retry();
                    transport_loss |= matches!(event, Event::Network | Event::Reconnecting);
                    if event != Event::Challenge {
                        bus.push(event);
                    }
                }
                let lost = if cfg!(target_os = "macos") {
                    established || transport_loss
                } else {
                    established && transport_loss && !code.success()
                };
                if lost && !unsafe_retry && !requested && !lost_parent && !session.stopping() {
                    session.network_loss();
                }
                bus.push(if code.success() || requested {
                    Event::Exited
                } else {
                    Event::Failed
                });
                return Ok(());
            }
        } else {
            return Err(FAILED);
        }
        #[cfg(target_os = "macos")]
        if established && !requested && !session.stopping() && bus.take_reconnect(launch_id) {
            if child.reconnect() {
                bus.push(Event::Reconnecting);
            }
        }
        if !lost_parent && !parent.alive() {
            lost_parent = true;
            bus.push(Event::ParentGone);
        }
        if stopping.is_none()
            && (session.take_stop()
                || ((lost_parent || session.stopping()) && Instant::now() >= retry_stop))
        {
            retry_stop = Instant::now() + Duration::from_secs(5);
            drop(pending.take());
            if cancel(&mut child) {
                requested = true;
                stopping = Some(Instant::now());
                bus.push(Event::Stopping);
            } else {
                session.stop_failed();
                bus.push(Event::StopFailed);
            }
        }
        if stopping.is_some_and(|t| t.elapsed() > Duration::from_secs(15)) {
            stopping = None;
            requested = false;
            session.stop_failed();
            bus.push(Event::StopFailed);
        }
        if pending.is_some() && started.elapsed() > INPUT_LIMIT {
            drop(pending.take());
            unsafe_retry = true;
            bus.push(Event::Timeout);
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Event::Challenge) => {
                unsafe_retry = true;
                if let Some(mut pipe) = pending.take() {
                    if !parent.alive() || session.stopping() {
                        continue;
                    }
                    bus.push(Event::Challenge);
                    let (answer_tx, answer_rx) = mpsc::sync_channel(1);
                    let target = target.clone();
                    let username = username.clone();
                    std::thread::spawn(move || {
                        let _ = answer_tx.send(vault::prompt_once(&target, &username, true));
                    });
                    let answer = loop {
                        if !parent.alive()
                            || session.stopping()
                            || started.elapsed() >= INPUT_LIMIT
                            || !matches!(child.try_wait(), Ok(None))
                        {
                            break Err(FAILED);
                        }
                        match answer_rx.recv_timeout(Duration::from_millis(200)) {
                            Ok(value) => break value,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(_) => break Err(FAILED),
                        }
                    };
                    match answer {
                        Ok(value) if value.validate_password().is_ok() => {
                            if !parent.alive() || session.stopping() {
                                continue;
                            }
                            if started.elapsed() > INPUT_LIMIT {
                                bus.push(Event::Timeout);
                                continue;
                            }
                            if pipe
                                .write_all(value.password.as_bytes())
                                .and_then(|_| pipe.write_all(b"\n"))
                                .is_err()
                            {
                                bus.push(Event::InputFailed);
                            }
                        }
                        Ok(_) => bus.push(Event::InputFailed),
                        Err(_) => bus.push(Event::Cancelled),
                    }
                } else {
                    bus.push(Event::InputRequired);
                }
            }
            Ok(event) => {
                unsafe_retry |= event.blocks_retry();
                transport_loss |= matches!(event, Event::Network | Event::Reconnecting);
                if event == Event::Tunnel {
                    established = true;
                    #[cfg(target_os = "macos")]
                    {
                        unsafe_retry = false;
                    }
                    session.configured();
                    transport_loss = false;
                    drop(pending.take());
                }
                if matches!(event, Event::Authentication | Event::Certificate) {
                    drop(pending.take());
                }
                bus.push(event);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(150))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_split_prompt_once_and_drops_unbounded_text() {
        let mut text = vec![b'X'; 8100];
        text.extend_from_slice(b"\nConnected to HTTPS on private.invalid\nOTP: ");
        let (tx, rx) = mpsc::sync_channel(12);
        let lines = std::cell::RefCell::new(Vec::new());
        drain(&text[..], tx, true, |s| {
            lines.borrow_mut().push(s.to_owned())
        });
        assert_eq!(
            *lines.borrow(),
            [
                super::super::console::LONG,
                "Connected to HTTPS on private.invalid",
                "OTP: "
            ]
        );
        assert_eq!(
            rx.into_iter().collect::<Vec<_>>(),
            [Event::Tls, Event::Challenge]
        );
    }
    #[cfg(windows)]
    #[test]
    fn stop_signal_reaches_only_our_isolated_fixture() {
        const NAME: &str = "oc::background::tests::stop_signal_reaches_only_our_isolated_fixture";
        const ROLE: &str = "ND_TEST_STOP_ROLE";
        match std::env::var(ROLE).as_deref() {
            Ok("child") => {
                unsafe extern "system" fn handler(event: u32) -> i32 {
                    if event == CTRL_C_EVENT {
                        std::process::exit(42);
                    }
                    0
                }
                assert_ne!(unsafe { SetConsoleCtrlHandler(Some(handler), 1) }, 0);
                eprintln!("ready");
                std::thread::sleep(Duration::from_secs(4));
                panic!("fixture did not receive Ctrl+C");
            }
            Ok("host") => {
                // This helper is itself an isolated hidden test process, not the test runner.
                use std::io::{BufRead, BufReader};
                unsafe {
                    SetConsoleCtrlHandler(None, 0);
                    FreeConsole();
                }
                let mut child = hidden(&std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--nocapture"])
                    .env(ROLE, "child")
                    .spawn()
                    .unwrap();
                let mut line = String::new();
                BufReader::new(child.stderr.take().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                assert_eq!(line.trim(), "ready");
                assert!(cancel(&mut child));
                assert_eq!(child.wait().unwrap().code(), Some(42));
            }
            _ => {
                let result = hidden(&std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--nocapture"])
                    .env(ROLE, "host")
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn local_child_has_redirected_handles_and_no_visible_window() {
        const NAME: &str =
            "oc::background::tests::local_child_has_redirected_handles_and_no_visible_window";
        if std::env::var_os("ND_FIXTURE_CHILD").is_some() {
            let window = unsafe { GetConsoleWindow() };
            assert!(
                window.is_null()
                    || unsafe {
                        windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(window)
                    } == 0
            );
            eprintln!("fixture-ready");
            let mut value = String::new();
            std::io::stdin().read_line(&mut value).unwrap();
            assert_eq!(value.trim(), "fixture");
            return;
        }
        use std::io::{BufRead, BufReader};
        let mut child = hidden(&std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("ND_FIXTURE_CHILD", "1")
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stderr.take().unwrap());
        let mut ready = String::new();
        output.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "fixture-ready");
        assert!(child.try_wait().unwrap().is_none());
        input.write_all(b"fixture\n").unwrap();
        drop(input);
        assert!(child.wait().unwrap().success());
    }
}
