use super::{
    archive::{Bytes, LARGE},
    Result,
};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const IO: &str = "无法读写配置，请检查本地文件权限、占用和磁盘空间";
const CHANGED: &str = "导入期间配置有变化，请重新核对";
#[cfg(windows)]
pub(super) use crate::bindings::{check_local_dir, check_local_file};

#[cfg(target_os = "macos")]
fn check_path(path: &Path, dir: bool) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, std::path::Component::ParentDir))
    {
        return Err(IO.into());
    }
    for p in path.ancestors() {
        let m = fs::symlink_metadata(p).map_err(|_| IO)?;
        let valid = if p == path && !dir {
            m.is_file()
        } else {
            m.is_dir()
        };
        if !valid {
            return Err(IO.into());
        }
    }
    Ok(())
}
#[cfg(target_os = "macos")]
pub(super) fn check_local_dir(path: &Path) -> Result<()> {
    check_path(path, true)
}
#[cfg(target_os = "macos")]
fn check_local_file(path: &Path) -> Result<()> {
    check_path(path, false)
}

pub fn read(path: &Path, max: usize) -> Result<Bytes> {
    check_local_file(path)?;
    let mut data = Bytes::default();
    let f = fs::File::open(path).map_err(|_| IO)?;
    if f.metadata().map_err(|_| IO)?.len() > max as u64 {
        return Err(LARGE.into());
    }
    f.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| IO)?;
    if data.len() > max {
        return Err(LARGE.into());
    }
    Ok(data)
}

fn ensure_dir(path: &Path) -> Result<()> {
    if !path.try_exists().map_err(|_| IO)? {
        ensure_dir(path.parent().ok_or(IO)?)?;
        fs::create_dir(path).map_err(|_| IO)?;
    }
    check_local_dir(path)?;
    Ok(())
}

struct Change {
    path: PathBuf,
    before: Option<Bytes>,
    after: Bytes,
}
#[derive(Default)]
pub struct Changes(Vec<Change>);
impl Changes {
    #[cfg(all(test, windows))]
    pub fn planned(&self, path: &Path) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|c| c.path == path)
            .map(|c| c.after.as_slice())
    }
    pub fn add(&mut self, path: PathBuf, after: Bytes) -> Result<()> {
        let before = if path.try_exists().map_err(|_| IO)? {
            Some(read(&path, 64 * 1024 * 1024)?)
        } else {
            None
        };
        self.replace(path, before, after)
    }

    pub fn replace(&mut self, path: PathBuf, before: Option<Bytes>, after: Bytes) -> Result<()> {
        if self.0.iter().any(|change| change.path == path) {
            return Err("配置目标路径重复，请检查本机配置目录".into());
        }
        if before.as_ref() != Some(&after) {
            self.0.push(Change {
                path,
                before,
                after,
            });
        }
        Ok(())
    }
    pub fn json(&mut self, path: PathBuf, value: &impl serde::Serialize) -> Result<()> {
        self.add(
            path,
            Zeroizing::new(serde_json::to_vec_pretty(value).map_err(|_| IO)?),
        )
    }
    pub fn replacements(&self) -> usize {
        self.0.iter().filter(|c| c.before.is_some()).count()
    }

    // Stage every file on its destination volume. Backups stay next to the originals.
    pub fn commit(self, verify: impl FnOnce() -> Result<()>) -> Result<()> {
        let id = uuid::Uuid::new_v4();
        let mut staged = Vec::new();
        for c in &self.0 {
            let dir = c.path.parent().ok_or(IO)?;
            ensure_dir(dir)?;
            let mut tmp = NamedTempFile::new_in(dir).map_err(|_| IO)?;
            tmp.write_all(&c.after)
                .and_then(|_| tmp.as_file().sync_all())
                .map_err(|_| IO)?;
            if read(tmp.path(), c.after.len())? != c.after {
                return Err(IO.into());
            }
            staged.push(tmp);
        }
        let mut applied = Vec::new();
        let result = (|| {
            for (c, tmp) in self.0.iter().zip(staged) {
                let backup = if let Some(old) = &c.before {
                    if read(&c.path, old.len())? != *old {
                        return Err(CHANGED.into());
                    }
                    let backup = c.path.with_file_name(format!(
                        "{}.{}.bak",
                        c.path.file_name().ok_or(IO)?.to_string_lossy(),
                        id
                    ));
                    fs::rename(&c.path, &backup).map_err(|_| IO)?;
                    Some(backup)
                } else {
                    None
                };
                applied.push((c, backup, false));
                tmp.persist_noclobber(&c.path).map_err(|_| IO)?;
                applied.last_mut().unwrap().2 = true;
                if read(&c.path, c.after.len())? != c.after {
                    return Err(IO.into());
                }
            }
            verify()
        })();
        if result.is_err() {
            let mut failed = false;
            for (c, backup, installed) in applied.into_iter().rev() {
                if installed
                    && (read(&c.path, c.after.len()).as_ref().ok() != Some(&c.after)
                        || fs::remove_file(&c.path).is_err())
                {
                    failed = true;
                    continue;
                }
                if let Some(old) = backup {
                    if c.path.exists() || fs::rename(old, &c.path).is_err() {
                        failed = true;
                    }
                }
            }
            if failed {
                return Err(format!("未能完全回滚，请检查配置目录中的 {id}.bak 备份"));
            }
        }
        result
    }
}

#[cfg(test)]
pub(crate) fn test_dir() -> tempfile::TempDir {
    // macOS TMPDIR starts at /var, a symlink to /private/var. Keep the
    // same no-symlink checks as the real Application Support directory.
    #[cfg(target_os = "macos")]
    return tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    #[cfg(windows)]
    tempfile::tempdir().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_and_conflict_protection() {
        let d = crate::migration::files::test_dir();
        let a = d.path().join("existing");
        let b = d.path().join("new");
        fs::write(&a, "old").unwrap();
        let stage = || {
            let mut changes = Changes::default();
            for file in [&a, &b] {
                changes
                    .add(file.clone(), Zeroizing::new(b"new".to_vec()))
                    .unwrap();
            }
            changes
        };
        assert!(stage().commit(|| Err("test".into())).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"old");
        assert!(!b.exists());
        let c = stage();
        fs::write(&a, "other").unwrap();
        assert!(c.commit(|| Ok(())).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"other");
        stage().commit(|| Ok(())).unwrap();
        assert!(b.exists());
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 3);
    }
}
