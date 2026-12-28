//! Mode-specific edits to the user's config.toml only. The API backup is
//! private to CODEX_HOME; neither TOML nor parser diagnostics cross IPC.
use crate::bindings::check_local_file;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[cfg(windows)]
use std::{
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    ptr::null,
};
use toml_edit::{value, DocumentMut};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, ReplaceFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    MOVEFILE_WRITE_THROUGH,
};
use zeroize::Zeroizing;

mod tools;

type Bytes = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, String>;
const LIMIT: u64 = 8 * 1024 * 1024;
const INVALID: &str = "无法解析 Codex 配置，请检查 config.toml";
const CONFLICT: &str = "Codex 配置或 API 备份已在外部修改，未覆盖，请重新核对";
const STORAGE: &str = "无法安全写入 Codex 配置，请检查目录权限或文件占用";
const NO_BACKUP: &str = "缺少可用的公司 API 原始配置，未切换";
const UNKNOWN: &str = "未识别出可管理的公司 API 或 ChatGPT 配置，未切换";
const BOM: &[u8] = b"\xef\xbb\xbf";
const SUBSCRIPTION_CONTEXT_WINDOW: i64 = 872_000;

// These values configure model transport, authentication or the company's
// model catalog. Projects, desktop settings, tools and workspace policy stay.
const API_KEYS: &[&str] = &[
    "model_provider",
    "model_providers",
    "forced_login_method",
    "model",
    "review_model",
    "model_catalog_json",
    "model_context_window",
    "model_auto_compact_token_limit",
    "openai_base_url",
    "chatgpt_base_url",
    "chatgpt_websocket_base_url",
    "openai_api_key",
    "api_key",
    "base_url",
    "auth_base_url",
    "openai_auth_base_url",
    "api_base_url",
    "experimental_bearer_token",
    "profile",
    "profiles",
];

pub struct Info {
    pub tool_port: Option<u16>,
    pub mode: String,
    pub backup: bool,
    pub provider: String,
    pub company_host: String,
    pub company_port: u16,
    pub revision: String,
}

pub struct Change {
    path: PathBuf,
    before: Bytes,
    after: Bytes,
    backup_revision: String,
}

fn parse(raw: &[u8]) -> Result<DocumentMut> {
    std::str::from_utf8(raw.strip_prefix(BOM).unwrap_or(raw))
        .map_err(|_| INVALID)?
        .parse::<DocumentMut>()
        .map_err(|_| INVALID.into())
}

fn read(path: &Path) -> Result<Bytes> {
    check_local_file(path).map_err(|_| "无法读取本地 Codex 配置，请检查文件位置和权限")?;
    let mut bytes = Bytes::default();
    File::open(path)
        .map_err(|_| INVALID)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.is_empty() || bytes.len() as u64 > LIMIT {
        return Err(INVALID.into());
    }
    Ok(bytes)
}

fn backup(path: &Path) -> Result<Option<Bytes>> {
    let dir = path.with_file_name("netdock");
    match fs::symlink_metadata(&dir) {
        #[cfg(target_os = "macos")]
        Ok(m) if m.is_dir() => {}
        #[cfg(windows)]
        Ok(m) if m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(STORAGE.into()),
    }
    let file = dir.join("api.toml");
    if file.try_exists().map_err(|_| STORAGE)? {
        read(&file).map(Some)
    } else {
        Ok(None)
    }
}

fn digest(active: &[u8], saved: Option<&Bytes>) -> String {
    let mut h = Sha256::new();
    h.update((active.len() as u64).to_le_bytes());
    h.update(active);
    if let Some(previous) = saved {
        h.update(previous.as_slice());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn provider(doc: &DocumentMut) -> Option<&str> {
    match doc.get("model_provider") {
        None => Some("openai"),
        Some(v) => v.as_str().filter(|s| !s.is_empty()),
    }
}

fn company(doc: &DocumentMut) -> Option<(String, u16)> {
    let id = provider(doc)?;
    if id == "openai"
        || doc
            .get("forced_login_method")
            .is_some_and(|m| m.as_str() != Some("api"))
    {
        return None;
    }
    let p = doc
        .get("model_providers")?
        .as_table_like()?
        .get(id)?
        .as_table_like()?;
    if p.get("requires_openai_auth")
        .is_some_and(|v| v.as_bool() != Some(false))
    {
        return None;
    }
    let endpoint = tauri::Url::parse(p.get("base_url")?.as_str()?).ok()?;
    if endpoint.scheme() != "https"
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        return None;
    }
    Some((
        endpoint.host_str()?.trim_matches(['[', ']']).to_owned(),
        endpoint.port_or_known_default()?,
    ))
}

fn subscription(doc: &DocumentMut) -> bool {
    provider(doc) == Some("openai")
        && API_KEYS.iter().all(|&k| {
            matches!(
                k,
                "model_provider"
                    | "model"
                    | "review_model"
                    | "model_context_window"
                    | "model_auto_compact_token_limit"
            ) || (cfg!(target_os = "macos")
                && k == "forced_login_method"
                && doc.get(k).and_then(|v| v.as_str()) == Some("chatgpt"))
                || !doc.contains_key(k)
        })
}

fn info(raw: &[u8], saved: Option<&Bytes>) -> Result<Info> {
    let doc = parse(raw)?;
    let prev = saved.and_then(|b| parse(b).ok()).and_then(|d| company(&d));
    let current = company(&doc);
    let mode = if current.is_some() {
        "api"
    } else if subscription(&doc) {
        "subscription"
    } else {
        "unknown"
    };
    let has_api = prev.is_some();
    let (company_host, company_port) = current.or(prev).unwrap_or_default();
    Ok(Info {
        tool_port: tools::port(&doc).ok().flatten(),
        mode: mode.to_owned(),
        provider: provider(&doc).unwrap_or_default().to_owned(),
        company_host,
        company_port,
        backup: has_api,
        revision: digest(raw, saved),
    })
}

pub fn inspect(home: &Path) -> Result<Info> {
    let path = home.join("config.toml");
    info(&read(&path)?, backup(&path)?.as_ref())
}

fn render(doc: &DocumentMut, style: &[u8]) -> Result<Bytes> {
    let text = Zeroizing::new(doc.to_string());
    let mut out = Bytes::default();
    if style.starts_with(BOM) {
        out.extend_from_slice(BOM);
    }
    if style.windows(2).any(|s| s == b"\r\n") {
        out.extend_from_slice(
            Zeroizing::new(text.replace("\r\n", "\n").replace('\n', "\r\n")).as_bytes(),
        );
    } else {
        out.extend_from_slice(text.as_bytes())
    }
    parse(&out)?;
    Ok(out)
}

fn for_subscription(raw: &[u8], port: Option<u16>) -> Result<Bytes> {
    let mut doc = parse(raw)?;
    if company(&doc).is_some() {
        tools::configure(&mut doc, None)?;
        for &key in API_KEYS {
            doc.remove(key);
        }
        doc["model_provider"] = value("openai");
    } else if !subscription(&doc) {
        return Err(UNKNOWN.into());
    }
    #[cfg(target_os = "macos")]
    {
        doc["forced_login_method"] = value("chatgpt");
    }
    doc["model_context_window"] = value(SUBSCRIPTION_CONTEXT_WINDOW);
    tools::configure(&mut doc, port)?;
    render(&doc, raw)
}

// Use the original bytes whenever possible. If the desktop changed unrelated
// settings meanwhile, keep the live common tables (including any deletions).
fn with_common(target: &[u8], live: &[u8], baseline: &[u8]) -> Result<Bytes> {
    if live == baseline {
        return Ok(Zeroizing::new(target.to_owned()));
    }
    let target_doc = parse(target)?;
    let mut doc = parse(live)?;
    tools::configure(&mut doc, None)?;
    for &key in API_KEYS {
        doc.remove(key);
        if let Some((k, v)) = target_doc.as_table().get_key_value(key) {
            doc.as_table_mut().insert_formatted(k, v.clone());
        }
    }
    tools::configure(&mut doc, tools::port(&target_doc)?)?;
    render(&doc, live)
}

#[cfg(target_os = "macos")]
pub(crate) fn preview_subscription(home: &Path) -> Result<()> {
    let path = home.join("config.toml");
    let original = read(&path)?;
    let saved = backup(&path)?;
    let current = info(&original, saved.as_ref())?;
    if current.mode != "api" || (saved.is_some() && !current.backup) {
        return Err(UNKNOWN.into());
    }
    let next = for_subscription(&original, Some(10818))?;
    let restored = with_common(&original, &next, &for_subscription(&original, Some(10818))?)?;
    if !subscription(&parse(&next)?) || restored != original || read(&path)? != original {
        return Err(CONFLICT.into());
    }
    Ok(())
}

fn managed(raw: &[u8]) -> Result<Bytes> {
    let mut doc = parse(raw)?;
    let port = tools::port(&doc)?;
    doc.as_table_mut().retain(|k, _| API_KEYS.contains(&k));
    if let Some(port) = port {
        doc["netdock_checked_tool_port"] = value(i64::from(port));
    }
    doc.set_trailing("");
    Ok(Zeroizing::new(doc.to_string().into_bytes()))
}

#[cfg(target_os = "macos")]
fn replace(path: &Path, expected: Option<&Bytes>, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() as u64 > LIMIT {
        return Err(STORAGE.into());
    }
    let mut tmp =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(STORAGE)?).map_err(|_| STORAGE)?;
    tmp.write_all(bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| STORAGE)?;
    if let Some(old) = expected {
        let original = File::open(path).map_err(|_| CONFLICT)?;
        original.try_lock().map_err(|_| CONFLICT)?;
        if read(path)?.as_slice() != old.as_slice() {
            return Err(CONFLICT.into());
        }
        tmp.persist(path).map_err(|_| STORAGE)?;
    } else {
        tmp.persist_noclobber(path).map_err(|_| CONFLICT)?;
    }
    if read(path)?.as_slice() != bytes {
        return Err(CONFLICT.into());
    }
    Ok(())
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

// Never truncate the live file. ReplaceFileW also carries its Windows ACL to
// the replacement. Verify the old bytes immediately before swapping.
#[cfg(windows)]
fn replace(path: &Path, expected: Option<&Bytes>, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() as u64 > LIMIT {
        return Err(STORAGE.into());
    }
    let dir = path.parent().ok_or(STORAGE)?;
    let tmp = dir.join(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut fd = File::options()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| STORAGE)?;
    let result = (|| -> Result<()> {
        fd.write_all(bytes)
            .and_then(|_| fd.sync_all())
            .map_err(|_| STORAGE)?;
        drop(fd);
        let to = wide(path);
        let from = wide(&tmp);
        if let Some(old) = expected {
            // Hold an open handle across the CAS check to exclude in-place
            // writers. Windows needs delete sharing for ReplaceFileW.
            let _guard = File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                .open(path)
                .map_err(|_| CONFLICT)?;
            if read(path)?.as_slice() != old.as_slice() {
                return Err(CONFLICT.into());
            }
            // Both path buffers are local, NUL terminated, and valid for this call.
            if unsafe { ReplaceFileW(to.as_ptr(), from.as_ptr(), null(), 0, null(), null()) } == 0 {
                return Err(STORAGE.into());
            }
        } else {
            // A new backup must not overwrite a file that appeared mid-switch.
            // No MOVEFILE_REPLACE_EXISTING. The buffers remain valid until return.
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
                return Err(STORAGE.into());
            }
        }
        if read(path)?.as_slice() != bytes {
            return Err(CONFLICT.into());
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    result
}

#[derive(Clone, Copy)]
pub enum Target {
    Subscription(u16),
    Api(u16),
}
#[cfg(windows)]
impl Target {
    pub fn port(self) -> u16 {
        match self {
            Self::Subscription(port) | Self::Api(port) => port,
        }
    }
}

fn with_tool_port(raw: &[u8], port: Option<u16>) -> Result<Bytes> {
    let mut doc = parse(raw)?;
    tools::configure(&mut doc, port)?;
    render(&doc, raw)
}

pub fn switch(home: &Path, expected: &str, target: Target) -> Result<Change> {
    let path = home.join("config.toml");
    let before = read(&path)?;
    let mut saved = backup(&path)?;
    let current = info(&before, saved.as_ref())?;
    if current.revision != expected {
        return Err(CONFLICT.into());
    }
    let after = match (current.mode.as_str(), target) {
        ("api", Target::Subscription(port)) => {
            if saved.is_some() && !current.backup {
                return Err("已有 netdock/api.toml 不是可用的公司 API 配置，请先核对该文件".into());
            }
            let next = for_subscription(&before, Some(port))?;
            // A second round-trip must not save NetDock's temporary proxy as
            // the user's original company environment.
            let original = if current.tool_port.is_some() {
                with_tool_port(&before, None)?
            } else {
                before.clone()
            };
            let directory = home.join("netdock");
            if !directory.exists() {
                fs::create_dir(&directory).map_err(|_| STORAGE)?;
            }
            if backup(&path)? != saved {
                return Err(CONFLICT.into());
            }
            replace(&directory.join("api.toml"), saved.as_ref(), &original)?;
            saved = Some(original);
            next
        }
        ("subscription", Target::Api(port)) => {
            let original = saved.as_ref().filter(|_| current.backup).ok_or(NO_BACKUP)?;
            let api = with_common(
                original,
                &before,
                &for_subscription(original, current.tool_port)?,
            )?;
            with_tool_port(&api, Some(port))?
        }
        ("subscription", Target::Subscription(port)) => for_subscription(&before, Some(port))?,
        ("api", Target::Api(port)) => with_tool_port(&before, Some(port))?,
        _ => return Err(UNKNOWN.into()),
    };
    if backup(&path)? != saved {
        return Err(CONFLICT.into());
    }
    if before != after {
        replace(&path, Some(&before), &after)?;
    }
    Ok(Change {
        path,
        before,
        after,
        backup_revision: digest(&[], saved.as_ref()),
    })
}

impl Change {
    fn checked(&self) -> Result<Bytes> {
        let live = read(&self.path)?;
        if digest(&[], backup(&self.path)?.as_ref()) != self.backup_revision
            || managed(&live)? != managed(&self.after)?
        {
            return Err(CONFLICT.into());
        }
        Ok(live)
    }
    pub fn rollback(self) -> Result<()> {
        let live = self.checked()?;
        if self.before == self.after {
            return Ok(());
        }
        let previous = with_common(&self.before, &live, &self.after)?;
        replace(&self.path, Some(&live), &previous)
    }
    pub fn commit(self) -> Result<()> {
        self.checked().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const API: &str = r#"# company profile
model_provider = "testing"
model = "mock"
model_catalog_json = "/tmp/mock.json"
forced_login_method = "api"
model_context_window = 1050000
model_auto_compact_token_limit = 800000
model_reasoning_effort = "medium"
openai_base_url = "https://not-a-subscription.invalid"
[model_providers.testing]
name = "API"
base_url = "https://test.invalid:8443/v1"
wire_api = "responses"
experimental_bearer_token = "DUMMY"
[projects.one]
trust_level = "trusted"
[desktop]
pinned = true
"#;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new(api: &[u8]) -> Self {
            let root =
                std::env::temp_dir().join(format!("netdock-codex-test-{}", uuid::Uuid::new_v4()));
            #[cfg(target_os = "macos")]
            let root = root
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap()
                .join(root.file_name().unwrap());
            fs::create_dir(&root).unwrap();
            fs::write(root.join("config.toml"), api).unwrap();
            Self(root)
        }
        fn change(&self, sub: bool) -> Change {
            switch(
                &self.0,
                &inspect(&self.0).unwrap().revision,
                if sub {
                    Target::Subscription(20809)
                } else {
                    Target::Api(20808)
                },
            )
            .unwrap()
        }
        fn config(&self) -> PathBuf {
            self.0.join("config.toml")
        }
        fn saved(&self) -> PathBuf {
            self.0.join("netdock/api.toml")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn api_roundtrip_handles_bom_and_crlf_and_keeps_unrelated_preferences() {
        let bytes = [BOM, API.replace('\n', "\r\n").as_bytes()].concat();
        let f = Fixture::new(&bytes);
        let original = inspect(&f.0).unwrap();
        assert_eq!(original.mode, "api");
        assert_eq!(original.provider, "testing");
        assert_eq!(original.company_host, "test.invalid");
        assert_eq!(original.company_port, 8443);
        assert!(!original.backup);
        f.change(true).commit().unwrap();
        let current = inspect(&f.0).unwrap();
        assert_eq!(current.mode, "subscription");
        assert_eq!(current.provider, "openai");
        assert!(current.backup);
        assert_eq!(current.company_host, "test.invalid");
        let raw = read(&f.config()).unwrap();
        assert!(raw.starts_with(BOM));
        assert!(!String::from_utf8_lossy(&raw).contains("DUMMY"));
        let doc = parse(&raw).unwrap();
        assert_eq!(doc["model_context_window"].as_integer(), Some(872_000));
        for &k in API_KEYS {
            if cfg!(target_os = "macos") && k == "forced_login_method" {
                assert_eq!(doc[k].as_str(), Some("chatgpt"));
            } else if !matches!(k, "model_provider" | "model_context_window") {
                assert!(!doc.contains_key(k));
            }
        }
        assert_eq!(doc["model_reasoning_effort"].as_str(), Some("medium"));
        assert_eq!(
            doc["projects"]["one"]["trust_level"].as_str(),
            Some("trusted")
        );
        assert_eq!(fs::read(f.saved()).unwrap(), bytes);
        f.change(true).commit().unwrap();
        f.change(false).commit().unwrap();
        let api = read(&f.config()).unwrap();
        assert_eq!(inspect(&f.0).unwrap().tool_port, Some(20808));
        assert_eq!(with_tool_port(&api, None).unwrap().as_slice(), bytes);
        f.change(true).rollback().unwrap();
        assert_eq!(fs::read(f.config()).unwrap(), api.as_slice());
        assert_eq!(fs::read(f.saved()).unwrap(), bytes);
    }

    #[test]
    fn subscription_recheck_overrides_window_and_can_roll_back() {
        let original = b"model = 'custom'\nmodel_context_window = 272000\n";
        let f = Fixture::new(original);
        let change = f.change(true);
        let doc = parse(&read(&f.config()).unwrap()).unwrap();
        assert_eq!(doc["model_context_window"].as_integer(), Some(872_000));
        assert_eq!(doc["model"].as_str(), Some("custom"));
        assert!(!f.saved().exists());
        change.rollback().unwrap();
        assert_eq!(fs::read(f.config()).unwrap(), original);
    }

    #[test]
    fn tool_proxy_upgrades_an_existing_subscription_and_preserves_other_variables() {
        let f = Fixture::new(
            b"model_provider = 'openai'\n[shell_environment_policy.set]\nKEEP = 'yes'\n",
        );
        f.change(true).commit().unwrap();
        let active = inspect(&f.0).unwrap();
        assert_eq!(active.tool_port, Some(20809));
        let doc = parse(&read(&f.config()).unwrap()).unwrap();
        assert_eq!(doc["model_context_window"].as_integer(), Some(872_000));
        let vars = &doc["shell_environment_policy"]["set"];
        assert_eq!(vars["HTTPS_PROXY"].as_str(), Some("http://127.0.0.1:20809"));
        assert_eq!(vars["KEEP"].as_str(), Some("yes"));
        let change = switch(&f.0, &active.revision, Target::Subscription(10809)).unwrap();
        assert_eq!(inspect(&f.0).unwrap().tool_port, Some(10809));
        change.rollback().unwrap();
        assert_eq!(inspect(&f.0).unwrap().tool_port, Some(20809));
    }

    #[test]
    fn api_return_removes_only_owned_vars_and_rejects_conflicting_edits() {
        let f = Fixture::new(API.as_bytes());
        f.change(true).commit().unwrap();
        let mut doc = parse(&read(&f.config()).unwrap()).unwrap();
        doc["shell_environment_policy"]["set"]["NEW"] = value("keep");
        fs::write(f.config(), doc.to_string()).unwrap();
        f.change(false).commit().unwrap();
        let restored = parse(&read(&f.config()).unwrap()).unwrap();
        let vars = restored["shell_environment_policy"]["set"]
            .as_table_like()
            .unwrap();
        assert!(vars.get("NETDOCK_ISP_PORT").is_none());
        assert_eq!(
            vars.get("NETDOCK_PROXY_PORT").unwrap().as_str(),
            Some("20808")
        );
        assert_eq!(
            vars.get("HTTPS_PROXY").unwrap().as_str(),
            Some("http://127.0.0.1:20808")
        );
        assert!(vars
            .get("NO_PROXY")
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with(",test.invalid"));
        assert_eq!(vars.get("NEW").unwrap().as_str(), Some("keep"));
        let change = f.change(true);
        let mut edited = parse(&read(&f.config()).unwrap()).unwrap();
        edited["shell_environment_policy"]["set"]["HTTP_PROXY"] = value("custom");
        fs::write(f.config(), edited.to_string()).unwrap();
        assert!(change.rollback().is_err());
        assert_eq!(inspect(&f.0).unwrap().tool_port, None);
        let f = Fixture::new(
            format!("{API}\n[shell_environment_policy.set]\nhttps_proxy='mine'\n").as_bytes(),
        );
        assert!(switch(
            &f.0,
            &inspect(&f.0).unwrap().revision,
            Target::Subscription(20809)
        )
        .is_err());
        assert!(!f.saved().exists());
    }

    #[test]
    fn desktop_edits_survive_commit_and_rollback() {
        let f = Fixture::new(API.as_bytes());
        let change = f.change(true);
        let mut prefs = parse(&read(&f.config()).unwrap()).unwrap();
        prefs.remove("projects");
        prefs["desktop"]["pinned"] = value(false);
        prefs["plugins"]["mock"]["enabled"] = value(true);
        fs::write(f.config(), prefs.to_string()).unwrap();
        change.commit().unwrap();
        let back = f.change(false);
        let mut api = parse(&read(&f.config()).unwrap()).unwrap();
        assert!(!api.contains_key("projects"));
        assert_eq!(api["desktop"]["pinned"].as_bool(), Some(false));
        assert_eq!(api["model_provider"].as_str(), Some("testing"));
        assert_eq!(api["model_context_window"].as_integer(), Some(1_050_000));
        assert_eq!(
            api["model_auto_compact_token_limit"].as_integer(),
            Some(800_000)
        );
        assert_eq!(api["plugins"]["mock"]["enabled"].as_bool(), Some(true));
        api["desktop"]["mode"] = value("test");
        fs::write(f.config(), api.to_string()).unwrap();
        back.rollback().unwrap();
        let final_doc = parse(&read(&f.config()).unwrap()).unwrap();
        assert!(subscription(&final_doc));
        assert_eq!(
            final_doc["model_context_window"].as_integer(),
            Some(872_000)
        );
        assert!(!final_doc.contains_key("model_auto_compact_token_limit"));
        assert_eq!(final_doc["desktop"]["mode"].as_str(), Some("test"));
    }

    #[test]
    fn stale_revision_or_external_provider_change_blocks_replacement() {
        let f = Fixture::new(API.as_bytes());
        let rev = inspect(&f.0).unwrap().revision;
        fs::write(f.config(), format!("{API}\n# external change\n")).unwrap();
        assert!(switch(&f.0, &rev, Target::Subscription(20809)).is_err());
        assert!(!f.saved().exists());
        let change = f.change(true);
        fs::write(f.config(), "model_provider = 'unknown'\n").unwrap();
        assert!(change.rollback().is_err());
        assert_eq!(inspect(&f.0).unwrap().mode, "unknown");
        assert_eq!(
            fs::read_to_string(f.config()).unwrap(),
            "model_provider = 'unknown'\n"
        );
    }

    #[test]
    fn an_open_writer_or_invalid_backup_never_loses_the_current_api_profile() {
        let f = Fixture::new(API.as_bytes());
        let rev = inspect(&f.0).unwrap().revision;
        let writer = File::options().append(true).open(f.config()).unwrap();
        #[cfg(target_os = "macos")]
        writer.try_lock().unwrap();
        assert!(switch(&f.0, &rev, Target::Subscription(20809)).is_err());
        drop(writer);
        assert_eq!(fs::read_to_string(f.config()).unwrap(), API);
        assert_eq!(fs::read_to_string(f.saved()).unwrap(), API);
        fs::write(f.saved(), "# another file").unwrap();
        let rev = inspect(&f.0).unwrap().revision;
        assert!(switch(&f.0, &rev, Target::Subscription(20809)).is_err());
        assert_eq!(fs::read_to_string(f.config()).unwrap(), API);
        assert_eq!(fs::read_to_string(f.saved()).unwrap(), "# another file");
    }

    #[test]
    fn requires_api_backup_and_rejects_invalid_or_mixed_profiles() {
        let f = Fixture::new(b"model_provider = 'openai'\n");
        let info = inspect(&f.0).unwrap();
        assert!(switch(&f.0, &info.revision, Target::Api(20808)).is_err());
        fs::write(
            f.config(),
            "model_provider = 'openai'\nforced_login_method = 'api'\n",
        )
        .unwrap();
        assert_eq!(inspect(&f.0).unwrap().mode, "unknown");
        fs::write(f.config(), "model_provider = 'DUMMY").unwrap();
        assert!(matches!(inspect(&f.0),Err(e) if !e.contains("DUMMY")));
    }

    #[test]
    #[ignore = "read only the configured API TOML and simulate transitions in memory"]
    fn local_read_only_preview() -> Result<()> {
        #[cfg(target_os = "macos")]
        let root = crate::codex::apple::home()?;
        #[cfg(windows)]
        let root = std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("USERPROFILE").map(|v| PathBuf::from(v).join(".codex")))
            .ok_or(INVALID)?;
        let path = root.join("config.toml");
        let live = read(&path)?;
        let saved = backup(&path)?;
        let current = info(&live, saved.as_ref())?;
        let api = if current.mode == "subscription" {
            let original = saved.as_ref().ok_or(NO_BACKUP)?;
            let merged = with_common(
                original,
                &live,
                &for_subscription(original, current.tool_port)?,
            )?;
            with_tool_port(&merged, Some(20808))?
        } else {
            with_tool_port(&live, Some(20808))?
        };
        let office = info(&api, saved.as_ref())?;
        let candidate = for_subscription(&api, Some(20809))?;
        if !subscription(&parse(&candidate)?)
            || office.mode != "api"
            || office.tool_port != Some(20808)
            || office.company_host != current.company_host
            || tools::port(&parse(&candidate)?)? != Some(20809)
            || with_common(&api, &candidate, &for_subscription(&api, Some(20809))?)? != api
            || read(&path)? != live
            || backup(&path)? != saved
        {
            return Err(CONFLICT.into());
        }
        Ok(())
    }
}
