//! Only the selected company provider is portable. Never copy arbitrary TOML,
//! tool commands, project trust, shell policy, or user login state.
use super::{
    archive::{Bytes, Entries, INVALID},
    files::{read, Changes},
    Result,
};
use std::path::{Path, PathBuf};
use toml_edit::{value, DocumentMut, Item, Table};
use zeroize::Zeroizing;

const API: &str = "api.toml";
const MODELS: &str = "models.json";
const BAD: &str = "无法迁移 Codex 公司 API，请检查服务商配置及模型清单";
const MAX: usize = 8 * 1024 * 1024;
const KEYS: &[&str] = &[
    "model_provider",
    "forced_login_method",
    "model",
    "review_model",
    "model_context_window",
    "model_auto_compact_token_limit",
    "model_catalog_json",
    "openai_api_key",
    "api_key",
    "experimental_bearer_token",
];

pub fn home() -> Result<PathBuf> {
    let dir = std::env::var_os("CODEX_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(|s| PathBuf::from(s).join(".codex"))
        })
        .filter(|p| p.is_absolute())
        .ok_or(BAD)?;
    Ok(dir)
}
fn parse(bytes: &[u8]) -> Result<DocumentMut> {
    std::str::from_utf8(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
        .map_err(|_| BAD)?
        .parse()
        .map_err(|_| BAD.into())
}
fn model_list(data: &[u8]) -> Result<()> {
    if data.len() > MAX
        || !serde_json::from_slice::<serde_json::Value>(data).is_ok_and(|v| v["models"].is_array())
    {
        return Err(BAD.into());
    }
    Ok(())
}
fn scalar(item: &Item) -> Result<Item> {
    if let Some(s) = item.as_str() {
        Ok(value(s))
    } else if let Some(i) = item.as_integer() {
        Ok(value(i))
    } else if let Some(b) = item.as_bool() {
        Ok(value(b))
    } else {
        Err(BAD.into())
    }
}
fn filter(doc: &DocumentMut) -> Result<Option<DocumentMut>> {
    let Some(id) = doc
        .get("model_provider")
        .and_then(Item::as_str)
        .filter(|s| *s != "openai")
    else {
        return Ok(None);
    };
    if id.is_empty()
        || id.chars().any(char::is_control)
        || doc
            .get("forced_login_method")
            .is_some_and(|m| m.as_str() != Some("api"))
    {
        return Ok(None);
    }
    let Some(p) = doc
        .get("model_providers")
        .and_then(|v| v.get(id))
        .and_then(Item::as_table_like)
    else {
        return Ok(None);
    };
    let url =
        tauri::Url::parse(p.get("base_url").and_then(Item::as_str).ok_or(BAD)?).map_err(|_| BAD)?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || p.get("requires_openai_auth")
            .is_some_and(|v| v.as_bool() != Some(false))
    {
        return Err(BAD.into());
    }
    let mut result = DocumentMut::new();
    for &k in KEYS {
        if let Some(v) = doc.get(k) {
            result[k] = scalar(v)?;
        }
    }
    let mut provider = Table::new();
    for (k, v) in p.iter() {
        match k {
            "name"
            | "base_url"
            | "wire_api"
            | "experimental_bearer_token"
            | "env_key"
            | "env_key_instructions"
            | "requires_openai_auth"
            | "request_max_retries"
            | "stream_max_retries"
            | "stream_idle_timeout_ms"
            | "supports_websockets"
            | "websocket_connect_timeout_ms" => {
                provider[k] = scalar(v)?;
            }
            "http_headers" | "query_params" => {
                let mut table = Table::new();
                for (name, field) in v.as_table_like().ok_or(BAD)?.iter() {
                    table[name] = value(field.as_str().ok_or(BAD)?);
                }
                provider[k] = Item::Table(table);
            }
            _ => {
                return Err("公司 API 包含暂不支持的服务商字段，请取消勾选 Codex 后单独设置".into())
            }
        }
    }
    result["model_providers"][id] = Item::Table(provider);
    Ok(Some(result))
}
fn render(doc: &DocumentMut) -> Result<Bytes> {
    let bytes = Zeroizing::new(doc.to_string().into_bytes());
    if bytes.len() > MAX {
        return Err(BAD.into());
    }
    parse(&bytes)?;
    Ok(bytes)
}

#[cfg(windows)]
pub fn export(dir: &Path, entries: &mut Entries) -> Result<()> {
    for path in [dir.join("config.toml"), dir.join("netdock/api.toml")] {
        if !path.try_exists().map_err(|_| BAD)? {
            continue;
        }
        let Some(mut api) = filter(&parse(&read(&path, MAX)?)?)? else {
            continue;
        };
        if let Some(catalog) = api.get("model_catalog_json") {
            let path = Path::new(catalog.as_str().ok_or(BAD)?);
            if path.extension().and_then(|s| s.to_str()) != Some("json")
                || path
                    .file_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case("auth.json"))
            {
                return Err(BAD.into());
            }
            let data = read(path, MAX)?;
            model_list(&data)?;
            entries.insert(MODELS.into(), data);
            api["model_catalog_json"] = value(MODELS);
        }
        entries.insert(API.into(), render(&api)?);
        break;
    }
    Ok(())
}

pub fn prepare(
    dir: &Path,
    entries: &mut Entries,
    changes: &mut Changes,
    mac: bool,
) -> Result<String> {
    let data = entries.remove(API).ok_or(INVALID)?;
    if data.len() > MAX {
        return Err(BAD.into());
    }
    let mut api = filter(&parse(&data)?)?.ok_or(BAD)?;
    let id = api["model_provider"].as_str().ok_or(BAD)?.to_owned();
    let host = tauri::Url::parse(
        api["model_providers"][&id]["base_url"]
            .as_str()
            .ok_or(BAD)?,
    )
    .map_err(|_| BAD)?
    .host_str()
    .ok_or(BAD)?
    .to_owned();
    let folder = dir.join("netdock");
    if api.contains_key("model_catalog_json") {
        let models = entries.remove(MODELS).ok_or(BAD)?;
        model_list(&models)?;
        let file = folder.join("models.json");
        api["model_catalog_json"] = value(file.to_str().ok_or(BAD)?);
        changes.add(file, models)?;
    }
    let path = dir.join("config.toml");
    let exists = path.try_exists().map_err(|_| BAD)?;
    let original = exists.then(|| read(&path, MAX)).transpose()?;
    let mut active = original
        .as_ref()
        .map(|bytes| parse(bytes))
        .transpose()?
        .unwrap_or_default();
    if mac {
        for &k in KEYS {
            active.remove(k);
            if let Some(v) = api.get(k) {
                active[k] = v.clone();
            }
        }
        if !active.contains_key("model_providers") {
            active["model_providers"] = Item::Table(Table::new());
        }
        let providers = active["model_providers"].as_table_mut().ok_or(BAD)?;
        providers.insert(&id, api["model_providers"][&id].clone());
        changes.replace(path, original, render(&active)?)?;
    } else if !exists {
        changes.replace(
            path,
            None,
            Zeroizing::new(b"model_provider = \"openai\"\n".to_vec()),
        )?;
    } else if active
        .get("model_provider")
        .is_some_and(|p| p.as_str() != Some("openai"))
    {
        return Err("目标机已有启用中的第三方 API。请先切到订阅模式，或取消勾选 Codex。".into());
    }
    changes.add(folder.join(API), render(&api)?)?;
    Ok(format!(
        "Codex 公司 API（{host}）{}",
        if mac {
            "，更新当前 config.toml 的服务商设置"
        } else {
            "，保存到 netdock/api.toml，手动切换生效"
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_selected_provider_and_local_catalog() {
        let d = crate::migration::files::test_dir();
        let src = d.path().join("from");
        let dest = d.path().join("to");
        std::fs::create_dir(&src).unwrap();
        std::fs::create_dir(&dest).unwrap();
        let catalog = src.join("catalog.json");
        std::fs::write(&catalog, r#"{"models":[]}"#).unwrap();
        let mut doc = parse(
            br#"
model_provider="office"
[model_providers.office]
base_url="https://example.invalid/v1"
experimental_bearer_token="test-only"
[model_providers.other]
name="excluded"
[mcp_servers.private]
command="excluded"
"#,
        )
        .unwrap();
        doc["model_catalog_json"] = value(catalog.to_str().unwrap());
        std::fs::write(src.join("config.toml"), doc.to_string()).unwrap();
        std::fs::write(dest.join("config.toml"), "[features]\nkeep=true\n").unwrap();
        let mut e = Entries::new();
        #[cfg(windows)]
        export(&src, &mut e).unwrap();
        #[cfg(not(windows))]
        {
            e.insert(API.into(), render(&filter(&doc).unwrap().unwrap()).unwrap());
            e.insert(MODELS.into(), read(&catalog, MAX).unwrap());
        }
        assert!(!std::str::from_utf8(&e[API]).unwrap().contains("excluded"));
        for mac in [false, true] {
            let mut c = Changes::default();
            prepare(&dest, &mut e.clone(), &mut c, mac).unwrap();
            c.commit(|| Ok(())).unwrap();
            let active = parse(&read(&dest.join("config.toml"), MAX).unwrap()).unwrap();
            assert_eq!(active.contains_key("model_provider"), mac);
            assert_eq!(active["features"]["keep"].as_bool(), Some(true));
            let saved = parse(&read(&dest.join("netdock/api.toml"), MAX).unwrap()).unwrap();
            assert_eq!(
                Path::new(saved["model_catalog_json"].as_str().unwrap()),
                dest.join("netdock/models.json")
            );
        }
    }
}
