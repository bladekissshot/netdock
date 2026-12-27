//! Publish only headless predicates. Never write a proxy configuration,
//! account, node, or subscription to the watched directory.
use super::INVALID;
use crate::bindings::check_local_file;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

fn tag(set: &Value) -> Result<&str, String> {
    set["tag"]
        .as_str()
        .filter(|s| {
            s.starts_with("nd-live-")
                && s.len() < 96
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .ok_or_else(|| INVALID.into())
}

#[cfg(windows)]
pub(super) fn validate(exe: &Path, set: &Value) -> Result<(), String> {
    let root = exe.parent().and_then(Path::parent).ok_or(INVALID)?;
    if exe != root.join("core/sing-box.exe") {
        return Err(INVALID.into());
    }
    validate_at(root, set)
}

pub(super) fn validate_at(root: &Path, set: &Value) -> Result<(), String> {
    let name = tag(set)?;
    let file = Path::new(set["path"].as_str().ok_or(INVALID)?);
    let dir = file
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .ok_or(INVALID)?;
    let id = Uuid::parse_str(dir.strip_prefix("live-").ok_or(INVALID)?).map_err(|_| INVALID)?;
    if file != root.join(format!("live-{id}")).join(format!("{name}.json"))
        || set != &json!({"type":"local","tag":name,"format":"source","path":file})
    {
        return Err(INVALID.into());
    }
    check_local_file(file)?;
    Ok(())
}

#[derive(Default)]
pub(crate) struct Session {
    files: Vec<PathBuf>,
    directory: PathBuf,
}

fn save(path: &Path, rules: &Value) -> Result<(), String> {
    super::super::storage::save(path, &json!({"version":3,"rules":rules}))
}

impl Session {
    pub(crate) fn prepare(root: &Path, config: &mut Value) -> Result<Self, String> {
        let directory = root.join(format!("live-{}", Uuid::new_v4()));
        fs::create_dir(&directory).map_err(|_| "无法创建实时规则目录")?;
        let mut session = Self {
            directory,
            files: Vec::new(),
        };
        for set in config["route"]["rule_set"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .filter(|s| s["type"] == "inline")
        {
            let name = tag(set)?;
            let file = session.directory.join(format!("{name}.json"));
            save(&file, &set["rules"])?;
            *set = json!({"tag":name,"type":"local","format":"source","path":file});
            session.files.push(file);
        }
        Ok(session)
    }

    // Only replace changed files. Keep the previous verified predicates
    // until both the rule files and the persisted plan have been committed.
    pub(crate) fn update(
        &self,
        current: &mut Value,
        next: &Value,
        commit: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let sets = current["route"]["rule_set"].as_array_mut().ok_or(INVALID)?;
        let updated = next["route"]["rule_set"].as_array().ok_or(INVALID)?;
        let mut changes = vec![];
        for (i, old) in sets
            .iter()
            .enumerate()
            .filter(|(_, s)| s["type"] == "inline")
        {
            let new = updated
                .iter()
                .find(|s| s["tag"] == old["tag"] && s["type"] == "inline")
                .ok_or(INVALID)?;
            if old != new {
                let path = self.directory.join(format!("{}.json", tag(old)?));
                check_local_file(&path)?;
                changes.push((i, path, new));
            }
        }
        let mut written = 0;
        let result = changes
            .iter()
            .try_for_each(|(_, path, new)| {
                save(path, &new["rules"])?;
                written += 1;
                Ok(())
            })
            .and_then(|_| commit());
        if let Err(e) = result {
            let mut restored = true;
            for (i, path, _) in changes[..written].iter().rev() {
                restored &= save(path, &sets[*i]["rules"]).is_ok();
            }
            return if restored {
                Err(e)
            } else {
                Err(format!("{e}。部分运行规则未能回退，请重新启动代理"))
            };
        }
        for (i, _, new) in changes {
            sets[i] = new.clone();
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = fs::remove_file(file);
        }
        if !self.directory.as_os_str().is_empty() {
            let _ = fs::remove_dir(&self.directory);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_plan_save_restores_rules_and_session_cleans_up() {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let mut current = json!({"route":{"rule_set":[
            {"type":"inline","tag":"nd-live-a","rules":[{"domain":["one.invalid"]}]},
            {"type":"inline","tag":"nd-live-b","rules":[{"domain":["two.invalid"]}]}
        ]}});
        let before = current.clone();
        let mut running = current.clone();
        let session = Session::prepare(&root, &mut running).unwrap();
        let file = &session.files[0];
        let mut set = running["route"]["rule_set"][0].clone();
        validate_at(&root, &set).unwrap();
        set["path"] = json!(root.join("plan.json"));
        assert!(validate_at(&root, &set).is_err());
        set["path"] = json!(&session.files[1]);
        assert!(validate_at(&root, &set).is_err());
        let old = fs::read(file).unwrap();
        let mut next = current.clone();
        next["route"]["rule_set"][0]["rules"][0]["domain"] = json!(["new.invalid"]);
        let error = session.update(&mut current, &next, || Err("failed".into()));
        assert_eq!(error.unwrap_err(), "failed");
        assert_eq!(current, before);
        assert_eq!(fs::read(file).unwrap(), old);
        session.update(&mut current, &next, || Ok(())).unwrap();
        assert_eq!(current, next);
        assert_ne!(fs::read(file).unwrap(), old);
        let directory = session.directory.clone();
        drop(session);
        assert!(!directory.exists());
    }
}
