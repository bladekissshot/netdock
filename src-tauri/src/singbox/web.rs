use serde_json::{json, Value};
const NO_SOURCE: &str = "缺少可识别的 DNS 配置";
pub(super) const ISP_WEB_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "chatgptusercontent.com",
    "openaiapi-site.azureedge.net",
    "gemini.google.com",
    "gemini.google",
    "gemini.gstatic.com",
    "bard.google.com",
    "geminiweb-pa.clients.google.com",
    "geminiweb-pa.clients6.google.com",
    "geminiweb-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "aistudio.google.com",
    "manhuagui.com",
];

// Browser domains remain pinned even when desktop integration is off.
pub(super) fn pinned(cfg: &mut Value) -> Result<Vec<Value>, String> {
    let dns_tag = "codex-isp-dns";
    // Windows can submit browser DNS on behalf of any process. Keep the
    // shared web-domain resolver on ISP regardless of the desktop provider.
    let mut resolver = cfg["dns"]["servers"]
        .as_array()
        .ok_or(NO_SOURCE)?
        .iter()
        .find(|s| s["type"] == "https" && s["detour"] == "proxy")
        .or_else(|| {
            cfg["dns"]["servers"]
                .as_array()?
                .iter()
                .find(|s| s["type"] == "https")
        })
        .cloned()
        .ok_or("未找到可用于 Codex 分流的远程 HTTPS DNS，请检查线路配置")?;
    resolver["tag"] = json!(dns_tag);
    resolver["detour"] = json!("isp");
    cfg["dns"]["servers"]
        .as_array_mut()
        .ok_or(NO_SOURCE)?
        .push(resolver);
    cfg["dns"]["independent_cache"] = json!(true);
    cfg["dns"]["rules"]
        .as_array_mut()
        .ok_or(NO_SOURCE)?
        .insert(0, json!({"domain_suffix":ISP_WEB_DOMAINS,"server":dns_tag}));
    Ok(vec![
        json!({"domain_suffix":ISP_WEB_DOMAINS,"network":"udp","port":443,"action":"reject"}),
        json!({"domain_suffix":ISP_WEB_DOMAINS,"outbound":"isp"}),
    ])
}
