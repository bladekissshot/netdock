//! Only Codex-launched shells get these variables. Leave other Windows apps
//! alone and never claim settings that predate NetDock's ownership marker.
use super::{Result, INVALID};
use toml_edit::{value, DocumentMut, Item};

const POLICY: &str = "shell_environment_policy";
const ISP: &str = "NETDOCK_ISP_PORT";
const NORMAL: &str = "NETDOCK_PROXY_PORT";
const CONFLICT: &str =
    "Codex 的 shell_environment_policy.set 中已有其他代理设置或受管值已变化，未覆盖，请先核对";

fn settings(port: u16, office: Option<&str>) -> [(&'static str, String); 6] {
    let url = format!("http://127.0.0.1:{port}");
    let mut bypass = "localhost,127.0.0.1,::1,[::1]".to_owned();
    if let Some(host) = office {
        bypass.push(',');
        bypass.push_str(host);
    }
    [
        (
            if office.is_some() { NORMAL } else { ISP },
            port.to_string(),
        ),
        ("HTTP_PROXY", url.clone()),
        ("HTTPS_PROXY", url.clone()),
        ("ALL_PROXY", url),
        ("NO_PROXY", bypass),
        ("NODE_USE_ENV_PROXY", "1".into()),
    ]
}

pub(super) fn port(doc: &DocumentMut) -> Result<Option<u16>> {
    let Some(set) = doc.get(POLICY).and_then(|p| p.get("set")) else {
        return Ok(None);
    };
    let set = set.as_table_like().ok_or(INVALID)?;
    let office = super::company(doc).map(|entry| entry.0);
    let marker = if office.is_some() { NORMAL } else { ISP };
    if set.iter().any(|(k, _)| {
        k != marker && (k.eq_ignore_ascii_case(ISP) || k.eq_ignore_ascii_case(NORMAL))
    }) {
        return Err(CONFLICT.into());
    }
    let Some(raw) = set.get(marker) else {
        return Ok(None);
    };
    let port = raw
        .as_str()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p != 0)
        .ok_or(CONFLICT)?;
    for (key, expected) in settings(port, office.as_deref()) {
        if set.get(key).and_then(Item::as_str) != Some(expected.as_str())
            || set
                .iter()
                .any(|(k, _)| k != key && k.eq_ignore_ascii_case(key))
        {
            return Err(CONFLICT.into());
        }
    }
    Ok(Some(port))
}

pub(super) fn configure(doc: &mut DocumentMut, target: Option<u16>) -> Result<()> {
    let old = port(doc)?;
    if old == target {
        return Ok(());
    }
    if target == Some(0) {
        return Err(INVALID.into());
    }
    if !doc.contains_key(POLICY) {
        let mut policy = toml_edit::Table::new();
        policy.set_implicit(true);
        doc[POLICY] = Item::Table(policy);
    }
    let office = super::company(doc).map(|entry| entry.0);
    let policy = doc[POLICY].as_table_like_mut().ok_or(INVALID)?;
    if !policy.contains_key("set") {
        policy.insert("set", Item::Table(toml_edit::Table::new()));
    }
    let set = policy
        .get_mut("set")
        .and_then(Item::as_table_like_mut)
        .ok_or(INVALID)?;
    for (key, val) in settings(target.or(old).ok_or(INVALID)?, office.as_deref()) {
        if old.is_none() && set.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
            return Err(CONFLICT.into());
        }
        if target.is_some() {
            set.insert(key, value(val));
        } else {
            set.remove(key);
        }
    }
    if set.is_empty() {
        policy.remove("set");
    }
    if policy.is_empty() {
        doc.remove(POLICY);
    }
    Ok(())
}
