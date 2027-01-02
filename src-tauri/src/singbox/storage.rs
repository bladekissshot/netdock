//! One local, editable profile. The executable and rule sets are independent of the source GUI.
use super::{
    import::{self, Snapshot},
    Plan,
};
#[cfg(windows)]
use super::{runtime, AppRule};
use crate::bindings::check_local_file;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(super) fn checksum(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const WRITE: &str = "无法保存至本地 singbox 目录，请检查磁盘空间和文件权限";
const ASSET: &str = "规则库来源不受支持或文件已改变，请重新导入";
pub const PROFILE: &str = "profile.json";
pub const PLAN: &str = "plan.json";
#[cfg(target_os = "macos")]
pub fn exe(_: &Path) -> PathBuf {
    bundled_core()
}

#[cfg(all(test, target_os = "macos"))]
pub fn bundled_core() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("gen/sing-box-1.13.14-darwin-arm64/sing-box")
}

#[cfg(all(not(test), target_os = "macos"))]
pub fn bundled_core() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.parent()?
                .parent()
                .map(|d| d.join("Resources/core/sing-box"))
        })
        .unwrap_or_default()
}
#[cfg(windows)]
pub fn exe(root: &Path) -> PathBuf {
    root.join("core/sing-box.exe")
}

pub fn read<T: DeserializeOwned>(file: &Path) -> Result<T, String> {
    check_local_file(file)?;
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    if fs::metadata(file).map_err(|_| WRITE)?.len() > 24 * 1024 * 1024 {
        return Err(format!("{name} 过大"));
    }
    let bytes = fs::read(file).map_err(|_| format!("无法读取 {name}"))?;
    serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).map_err(|e| {
        format!(
            "{name} 格式不正确，请检查第 {} 行、第 {} 列",
            e.line(),
            e.column()
        )
    })
}

fn replace(file: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = file.parent().ok_or(WRITE)?;
    fs::create_dir_all(dir).map_err(|_| WRITE)?;
    let temp = dir.join(format!("{}.tmp", Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    #[cfg(target_os = "macos")]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut fd = options
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| WRITE)?;
    let write = fd.write_all(bytes).and_then(|_| fd.sync_all());
    drop(fd);
    if write.and_then(|_| fs::rename(&temp, file)).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(WRITE.into());
    }
    Ok(())
}
pub fn save<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    let mut out = serde_json::to_vec_pretty(data).map_err(|_| WRITE)?;
    out.push(b'\n');
    replace(path, &out)
}

fn office_domains(root: &Path) -> Result<Vec<String>, String> {
    const INVALID: &str = "请检查 oc-domains.local.json，填写公司域名后缀数组";
    let file = root.join("oc-domains.local.json");
    if !file.try_exists().map_err(|_| INVALID)? {
        return Ok(Vec::new());
    }
    let names: Vec<String> = read(&file)?;
    if names.len() > 256 {
        return Err(INVALID.into());
    }
    names
        .iter()
        .map(|name| {
            import::suffix(name)
                .ok()
                .filter(|s| s.contains('.'))
                .ok_or_else(|| INVALID.into())
        })
        .collect()
}

pub fn load(root: &Path) -> Result<(Snapshot, Plan), String> {
    let mut source: Snapshot = read(&root.join(PROFILE))?;
    source.oc_domains = office_domains(root)?;
    import::refresh_catalog(&mut source)?;
    let mut plan: Plan = read(&root.join(PLAN))?;
    upgrade_routing(root, &mut plan)?;
    import::materialize(&source, &mut plan)?;
    super::system::normalize(&mut plan)?;
    Ok((source, plan))
}

pub fn initial(source: &Snapshot) -> Result<Plan, String> {
    let mut plan = Plan {
        bypass: Some(super::system::default_bypass()),
        ..Plan::default()
    };
    if super::system::busy(&plan, None) {
        plan.port = 20808;
        plan.isp_port = 20809;
    }
    #[cfg(windows)]
    {
        plan.apps = source.catalog["apps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p.as_str())
            .map(|path| AppRule {
                enabled: true,
                path: path.into(),
                target: "isp".into(),
            })
            .collect();
    }
    import::materialize(source, &mut plan)?;
    Ok(plan)
}

pub fn prepare(dir: &Path, root: &Path) -> Result<Snapshot, String> {
    for name in [
        "guiConfigs/guiNConfig.json",
        "guiConfigs/guiNDB.db",
        "binConfigs/config.json",
    ] {
        check_local_file(&dir.join(name))?;
    }
    let mut source = import::read(dir)?;
    source.oc_domains = office_domains(root)?;
    #[cfg(windows)]
    {
        let base = dir.join("bin/sing_box");
        runtime::verify(&base.join("sing-box.exe"))?;
        let exe = exe(root);
        if runtime::verify(&exe).is_err() {
            for name in ["sing-box.exe", "libcronet.dll"] {
                let bytes = fs::read(base.join(name)).map_err(|_| WRITE)?;
                replace(&exe.with_file_name(name), &bytes)?;
            }
            runtime::verify(&exe)?;
        }
    }
    for rule in source.template["route"]["rule_set"]
        .as_array_mut()
        .ok_or(ASSET)?
    {
        let path = Path::new(rule["path"].as_str().ok_or(ASSET)?);
        check_local_file(path)?;
        if !path.starts_with(dir.join("bin"))
            || path.extension().and_then(|s| s.to_str()) != Some("srs")
            || fs::metadata(path).map_err(|_| ASSET)?.len() > 64 * 1024 * 1024
        {
            return Err(ASSET.into());
        }
        let bytes = fs::read(path).map_err(|_| ASSET)?;
        let digest = checksum(&bytes);
        let file = root.join("assets").join(format!("{digest}.srs"));
        replace(&file, &bytes)?;
        rule["path"] = Value::String(file.to_str().ok_or(ASSET)?.into());
    }
    import::refresh_catalog(&mut source)?;
    Ok(source)
}

// Recover the old plan if writing the companion profile fails.
pub fn commit(root: &Path, source: &Snapshot, plan: &Plan) -> Result<(), String> {
    let fp = root.join(PLAN);
    let old = match fs::read(&fp) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(WRITE.into()),
    };
    save(&fp, plan)?;
    if let Err(err) = save(&root.join(PROFILE), source) {
        match old {
            Some(b) => replace(&fp, &b)?,
            None => {
                let _ = fs::remove_file(&fp);
            }
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn migrate(origin: &Path, root: &Path) -> Result<(Snapshot, Plan), String> {
    if !origin.join(PROFILE).is_file() {
        let source = prepare(origin, root)?;
        let defaults = initial(&source)?;
        return Ok((source, defaults));
    }
    let (mut source, mut plan) = load(origin)?;
    // A Windows profile stores absolute paths. Only use the content-addressed
    // asset name and require a matching file alongside the selected profile.
    for rule in source.template["route"]["rule_set"]
        .as_array_mut()
        .ok_or(ASSET)?
    {
        let name = rule["path"]
            .as_str()
            .ok_or(ASSET)?
            .rsplit(['\\', '/'])
            .next()
            .ok_or(ASSET)?;
        let digest = name.strip_suffix(".srs").ok_or(ASSET)?;
        if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(ASSET.into());
        }
        let src = origin.join("assets").join(name);
        check_local_file(&src)?;
        if fs::metadata(&src).map_err(|_| ASSET)?.len() > 64 * 1024 * 1024 {
            return Err(ASSET.into());
        }
        let bytes = fs::read(src).map_err(|_| ASSET)?;
        if checksum(&bytes) != digest {
            return Err(ASSET.into());
        }
        let dest = root.join("assets").join(name);
        replace(&dest, &bytes)?;
        rule["path"] = Value::String(dest.to_str().ok_or(ASSET)?.into());
    }
    plan.tun = false;
    plan.system_proxy = false;
    plan.clear_proxy = false;
    plan.clear_platform_rules();
    source.oc_domains = office_domains(root)?;
    plan.accept_insecure = false;
    plan.apps
        .retain(|app| !app.path.contains('\\') && !app.path.to_ascii_lowercase().ends_with(".exe"));
    import::refresh_catalog(&mut source)?;
    Ok((source, plan))
}

fn upgrade_routing(root: &Path, plan: &mut Plan) -> Result<(), String> {
    if plan.routing.is_none() {
        let seed = root.join("routing.local.json");
        if seed.try_exists().map_err(|_| WRITE)? {
            // A local migration is consumed only by plans predating the new field.
            // Saving even an empty list prevents a deleted rule from returning.
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Seed {
                routing: super::Routing,
                #[serde(default)]
                replace_apps: Vec<super::AppRule>,
            }
            let seed: Seed = read(&seed)?;
            plan.apps.retain(|app| !seed.replace_apps.contains(app));
            plan.routing = Some(seed.routing);
        } else {
            plan.routing = Some(Default::default())
        }
    }
    plan.legacy_api = false;
    plan.legacy_isp = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_upgrade_only_applies_to_legacy_plans() {
        // macOS can expose TMPDIR via /var, a symlink to /private/var.
        let root = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(root).unwrap();
        let mut raw = serde_json::json!(Plan::default());
        raw.as_object_mut().unwrap().remove("routing");
        raw["codexIsp"] = serde_json::json!(true);
        let legacy = || serde_json::from_value::<Plan>(raw.clone()).unwrap();
        let mut clean = legacy();
        upgrade_routing(dir.path(), &mut clean).unwrap();
        assert!(clean.policies().is_empty() && !clean.switch_enabled());
        save(&dir.path().join("routing.local.json"),&serde_json::json!({
           "routing":{"rules":[{"name":"example","suffix":["team.invalid"],"enabled":true,"target":"oc"}]}
        })).unwrap();
        let mut migrated = legacy();
        upgrade_routing(dir.path(), &mut migrated).unwrap();
        assert_eq!(migrated.policies().len(), 1);
        migrated.routing.as_mut().unwrap().rules.clear();
        let mut saved: Plan = serde_json::from_value(serde_json::json!(migrated)).unwrap();
        upgrade_routing(dir.path(), &mut saved).unwrap();
        assert!(saved.policies().is_empty());
    }
}
