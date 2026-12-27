use super::{
    import::{self, Snapshot},
    Plan,
};
#[cfg(windows)]
use crate::migration::archive::{LARGE, LIMIT};
use crate::migration::{
    archive::{Entries, INVALID},
    files::Changes,
    Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};
#[cfg(windows)]
use zeroize::Zeroizing;

const PROFILE: &str = "profile.json";
const PLAN: &str = "plan.json";
const ASSET: &str = "迁移包的 SRS 规则库缺失或校验失败";
#[cfg(windows)]
const CORE: &str = "未找到匹配的 Windows 内核，请导出包含内核的完整迁移包";
fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn rules(source: &mut Snapshot) -> Result<&mut Vec<Value>> {
    source
        .template
        .get_mut("route")
        .and_then(|v| v.get_mut("rule_set"))
        .and_then(Value::as_array_mut)
        .filter(|v| v.len() <= 240)
        .ok_or_else(|| ASSET.into())
}
fn filename(rule: &Value) -> Result<String> {
    let path = rule["path"].as_str().ok_or(ASSET)?;
    let name = path.rsplit(['\\', '/']).next().ok_or(ASSET)?;
    let digest = name.strip_suffix(".srs").ok_or(ASSET)?;
    if rule["type"] != "local"
        || rule["format"] != "binary"
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ASSET.into());
    }
    Ok(name.to_owned())
}
fn summary(source: &Snapshot, plan: &Plan) -> String {
    let count = |key: &str| source.catalog[key].as_array().map_or(0, Vec::len);
    format!(
        "sing-box · {} 个订阅，{} 个节点，{} 个 ISP 地址，端口 {} / {}",
        source.subscriptions.len(),
        count("nodes"),
        count("landings"),
        plan.port,
        plan.isp_port
    )
}
#[cfg(windows)]
fn core() -> [(&'static str, &'static str); 2] {
    [
        ("sing-box.exe", super::runtime::EXE),
        ("libcronet.dll", super::runtime::DLL),
    ]
}
#[cfg(windows)]
pub fn export(dir: &Path, entries: &mut Entries, include_core: bool) -> Result<Option<String>> {
    use crate::migration::files::read;
    if !dir.join(PROFILE).try_exists().map_err(|_| INVALID)? {
        return Ok(None);
    }
    let (mut source, mut plan) = super::storage::load(dir)?;
    import::compile(&source, &plan)?;
    let mut remaining = LIMIT;
    for rule in rules(&mut source)? {
        let name = filename(rule)?;
        let file = dir.join("assets").join(&name);
        if Path::new(rule["path"].as_str().ok_or(ASSET)?) != file {
            return Err(ASSET.into());
        }
        if !entries.contains_key(&name) {
            let bytes = read(&file, remaining.min(64 * 1024 * 1024))?;
            if name != format!("{}.srs", hash(&bytes)) {
                return Err(ASSET.into());
            }
            remaining = remaining.checked_sub(bytes.len()).ok_or(LARGE)?;
            entries.insert(name.clone(), bytes);
        }
        rule["path"] = json!(name);
    }
    if include_core {
        for (name, digest) in core() {
            let bytes = read(
                &dir.join("core").join(name),
                remaining.min(64 * 1024 * 1024),
            )?;
            if hash(&bytes) != digest {
                return Err(CORE.into());
            }
            remaining = remaining.checked_sub(bytes.len()).ok_or(LARGE)?;
            entries.insert(name.into(), bytes);
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        for app in &mut plan.apps {
            if let Ok(relative) = Path::new(&app.path).strip_prefix(&home) {
                app.path = format!("%USERPROFILE%\\{}", relative.to_string_lossy());
            }
        }
    }
    entries.insert(
        PROFILE.into(),
        Zeroizing::new(serde_json::to_vec(&source).map_err(|_| INVALID)?),
    );
    entries.insert(
        PLAN.into(),
        Zeroizing::new(serde_json::to_vec(&plan).map_err(|_| INVALID)?),
    );
    Ok(Some(summary(&source, &plan)))
}

pub fn present(entries: &Entries) -> bool {
    entries.contains_key(PROFILE)
}

pub fn prepare(
    dir: &Path,
    entries: &mut Entries,
    changes: &mut Changes,
    mac: bool,
) -> Result<String> {
    let mut take = |name: &str| {
        entries
            .remove(name)
            .filter(|b| b.len() <= 24 * 1024 * 1024)
            .ok_or(INVALID)
    };
    let mut source: Snapshot = serde_json::from_slice(&take(PROFILE)?).map_err(|_| INVALID)?;
    let mut plan: Plan = serde_json::from_slice(&take(PLAN)?).map_err(|_| INVALID)?;
    let mut used = BTreeSet::new();
    for rule in rules(&mut source)? {
        let name = filename(rule)?;
        if rule["path"] != name {
            return Err(ASSET.into());
        }
        let file = dir.join("assets").join(&name);
        if used.insert(name.clone()) {
            let data = entries.remove(&name).ok_or(ASSET)?;
            if name != format!("{}.srs", hash(&data)) {
                return Err(ASSET.into());
            }
            changes.add(file.clone(), data)?;
        }
        rule["path"] = json!(file.to_str().ok_or(ASSET)?);
    }
    import::refresh_catalog(&mut source)?;
    import::materialize(&source, &mut plan)?;
    plan.accept_insecure = false;
    plan.codex_isp = false;
    plan.codex_api = false;
    let mut note = summary(&source, &plan);
    changes.json(dir.join("startup.json"), &json!({"autoConnect":false}))?;
    if mac {
        entries.remove("sing-box.exe");
        entries.remove("libcronet.dll");
        plan.tun = false;
        plan.system_proxy = false;
        plan.clear_proxy = false;
        plan.apps.clear();
        plan.bypass = None;
        let mut cfg = import::compile(&source, &plan)?;
        let priority = super::web::pinned(&mut cfg)?;
        cfg["route"]["rules"]
            .as_array_mut()
            .ok_or(INVALID)?
            .splice(0..0, priority);
        changes.json(dir.join("config.json"), &cfg)?;
        note.push_str(
            "\n生成 macOS 双入口配置，跳过 Windows 进程规则，关闭自动连接、系统代理和 TUN。",
        );
    } else {
        #[cfg(windows)]
        {
            for (name, digest) in core() {
                let bytes = entries.remove(name).ok_or(CORE)?;
                if hash(&bytes) != digest {
                    return Err(CORE.into());
                }
                changes.add(dir.join("core").join(name), bytes)?;
            }
            for app in &mut plan.apps {
                if let Some(relative) = app.path.strip_prefix("%USERPROFILE%\\") {
                    let home = std::env::var_os("USERPROFILE").ok_or(INVALID)?;
                    app.path = Path::new(&home)
                        .join(relative)
                        .to_str()
                        .ok_or(INVALID)?
                        .to_owned();
                }
            }
            super::system::normalize(&mut plan)?;
            import::compile(&source, &plan)?;
            note.push_str("\n自动连接已关闭，请核对应用路径、系统代理和 TUN 后手动启动。");
        }
        #[cfg(not(windows))]
        return Err(INVALID.into());
    }
    changes.json(dir.join(PROFILE), &source)?;
    changes.json(dir.join(PLAN), &plan)?;
    Ok(note)
}

pub fn verify(dir: &Path) -> Result<()> {
    let (source, plan) = super::storage::load(dir)?;
    let exe = super::storage::exe(dir);
    #[cfg(windows)]
    {
        super::runtime::verify(&exe)?;
        import::compile(&source, &plan)?;
    }
    #[cfg(target_os = "macos")]
    {
        let cfg = super::manage::compile(&source, &plan)?;
        super::runtime::check(&exe, &cfg)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portable_profile_rebases_paths_and_skips_windows_features() {
        let d = crate::migration::files::test_dir();
        let to = d.path().join("to");
        let mut source = import::tests::profile();
        let bytes = b"test-only";
        let name = format!("{}.srs", hash(bytes));

        source.template["route"]["rule_set"] =
            json!([{"tag":"test","type":"local","format":"binary","path":name}]);
        let plan = Plan {
            tun: true,
            system_proxy: true,
            codex_api: true,
            accept_insecure: true,
            ..Default::default()
        };
        let mut e = Entries::new();
        #[cfg(windows)]
        {
            let from = d.path().join("from");
            let path = from.join("assets").join(&name);
            std::fs::create_dir_all(from.join("assets")).unwrap();
            std::fs::write(&path, bytes).unwrap();
            source.template["route"]["rule_set"][0]["path"] = json!(path);
            super::super::storage::commit(&from, &source, &plan).unwrap();
            export(&from, &mut e, false).unwrap().unwrap();
        }
        #[cfg(target_os = "macos")]
        {
            e.insert(name.clone(), bytes.to_vec().into());
            e.insert(PROFILE.into(), serde_json::to_vec(&source).unwrap().into());
            e.insert(PLAN.into(), serde_json::to_vec(&plan).unwrap().into());
            e.insert("sing-box.exe".into(), Default::default());
            e.insert("libcronet.dll".into(), Default::default());
        }
        super::super::storage::save(&to.join("startup.json"), &json!({"autoConnect":true}))
            .unwrap();
        let mut changes = Changes::default();
        assert!(prepare(&to, &mut e.clone(), &mut changes, false).is_err());
        let mut broken = e.clone();
        broken.get_mut(&name).unwrap()[0] ^= 1;
        assert!(prepare(&to, &mut broken, &mut Changes::default(), true).is_err());
        let mut changes = Changes::default();
        prepare(&to, &mut e, &mut changes, true).unwrap();
        assert!(e.is_empty());
        changes.commit(|| Ok(())).unwrap();
        let (s, p) = super::super::storage::load(&to).unwrap();
        assert!(!p.tun && !p.system_proxy && !p.codex_api && !p.accept_insecure);
        assert_eq!(
            s.template["route"]["rule_set"][0]["path"],
            json!(to.join("assets").join(name))
        );
        let cfg: Value = super::super::storage::read(&to.join("config.json")).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert!(!to.join("core").exists());
        assert!(
            !super::super::startup::Preference::load(&to)
                .unwrap()
                .auto_connect
        );
    }
}
