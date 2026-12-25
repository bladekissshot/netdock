//! One local, editable profile. The executable and rule sets are independent of the source GUI.
use super::{
    import::{self, Snapshot},
    runtime, AppRule, Plan,
};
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

const WRITE: &str = "无法保存至本地 singbox 目录，请检查磁盘空间和文件权限";
const ASSET: &str = "规则库来源不受支持或文件已改变，请重新导入";
pub const PROFILE: &str = "profile.json";
pub const PLAN: &str = "plan.json";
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
    let mut fd = fs::OpenOptions::new()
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
    for name in ["codex.exe", "telegram.exe"] {
        if !plan.apps.iter().any(|a| a.path.eq_ignore_ascii_case(name)) {
            plan.apps.push(AppRule {
                enabled: true,
                path: name.into(),
                target: "normal".into(),
            });
        }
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
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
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
