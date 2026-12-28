use super::*;
use crate::macos::{daemon, peer, receive_payload, send_payload};
use std::{
    io::{Read, Write},
    os::unix::{
        io::{AsFd, OwnedFd},
        net::UnixStream,
    },
    process::{Command, Stdio},
};

pub(super) const PROFILE: u8 = 1;
pub(super) const LOAD: u8 = 2;
pub(super) const AUTHORIZE: u8 = 3;
pub(super) const STORE: u8 = 4;
pub(super) const FORGET: u8 = 5;

fn access(action: u8, data: &[u8]) -> Result<Option<Record>> {
    if action == AUTHORIZE {
        // Check that the grant persists beyond this interactive read.
        let granted = read()?;
        let confirmed = silent(read)?;
        super::super::check_revision(
            confirmed.as_ref(),
            granted.as_ref().map(|r| r.revision.as_str()),
        )?;
        return Ok(confirmed.as_ref().map(metadata));
    }
    silent(|| match action {
        PROFILE => Ok(read()?.as_ref().map(metadata)),
        LOAD => read(),
        STORE => {
            set_generic_password(SERVICE, key(), data).map_err(failure)?;
            Ok(None)
        }
        FORGET => {
            delete_generic_password(SERVICE, key()).map_err(failure)?;
            Ok(None)
        }
        _ => Err(ERROR),
    })
}

pub(super) fn request(action: u8, data: &[u8]) -> Result<Option<Record>> {
    if cfg!(test) || !daemon::installed() {
        return access(action, data);
    }
    if !daemon::has_vault() {
        return Err("请重新打开 NetDock 完成后台升级");
    }
    let mut command = Command::new(daemon::executable());
    command.arg("--netdock-vault");
    invoke(command, action, data)
}

fn invoke(mut command: Command, action: u8, data: &[u8]) -> Result<Option<Record>> {
    let (mut stream, input) = UnixStream::pair().map_err(|_| ERROR)?;
    let mut child = command
        .stdin(Stdio::from(OwnedFd::from(input)))
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| ERROR)?;
    // Close the parent's duplicate of the child endpoint so a denied
    // Keychain read delivers EOF before we collect its exit status.
    drop(command);
    let result = (|| {
        stream.write_all(&[action]).map_err(|_| ERROR)?;
        send_payload(&mut stream, data)?;
        receive_payload(&mut stream)
    })();
    drop(stream);
    match child.wait().map_err(|_| ERROR)?.code() {
        Some(0) => serde_json::from_slice(&result?).map_err(|_| ERROR),
        Some(2) => Err(ACCESS),
        Some(3) => Err(LOCKED),
        _ => Err(ERROR),
    }
}

pub(crate) fn worker() -> Result<()> {
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| ERROR)?;
    let mut socket = UnixStream::from(fd);
    let (uid, pid) = peer(&socket).map_err(|_| ERROR)?;
    if uid == 0
        || uid != unsafe { libc::geteuid() }
        || pid != unsafe { libc::getppid() }
        || !daemon::allowed_code(&socket)
    {
        return Err(ERROR);
    }
    let mut action = [0];
    socket.read_exact(&mut action).map_err(|_| ERROR)?;
    let data = receive_payload(&mut socket)?;
    let record = match access(action[0], &data) {
        Err(ACCESS) => std::process::exit(2),
        Err(LOCKED) => std::process::exit(3),
        result => result?,
    };
    let response = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| ERROR)?);
    send_payload(&mut socket, &response)
}

#[test]
fn worker_exit_without_a_reply_returns_an_error() {
    assert!(invoke(Command::new("/usr/bin/false"), LOAD, &[]).is_err());
}

#[test]
#[ignore = "uses an isolated synthetic login Keychain record across signed processes"]
fn isolated_vault_service() {
    if std::env::var_os("NETDOCK_TEST_KEY").is_some() {
        return worker().unwrap();
    }
    let exe = std::env::var_os("NETDOCK_TEST_HELPER")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().unwrap());
    let request = |action, data: &[u8]| {
        let mut command = Command::new(&exe);
        command
            .args([
                "--ignored",
                "--exact",
                "oc::vault::helper::isolated_vault_service",
            ])
            .env("NETDOCK_TEST_KEY", key());
        invoke(command, action, data).unwrap()
    };
    let data = serde_json::to_vec(&crate::oc::tests::sample()).unwrap();
    assert!(request(LOAD, &[]).is_none());
    request(STORE, &data);
    let profile = request(PROFILE, &[]).unwrap();
    let saved = request(LOAD, &[]).unwrap();
    request(FORGET, &[]);
    assert!(request(LOAD, &[]).is_none());
    assert!(profile.account.unwrap().password.is_empty());
    assert_eq!(saved.account.unwrap().password, "fixture-only");
}
