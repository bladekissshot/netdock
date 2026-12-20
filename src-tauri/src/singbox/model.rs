use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub node: String,
    pub isp: String,
    pub port: u16,
    pub isp_port: u16,
    pub tun: bool,
    #[serde(default)]
    pub codex_isp: bool,
    pub system_proxy: bool,
    #[serde(default)]
    pub clear_proxy: bool,
    #[serde(default = "rule_mode")]
    pub route_mode: String,
    #[serde(default)]
    pub bypass: Option<String>,
    pub accept_insecure: bool,
    pub apps: Vec<AppRule>,
    pub domains: Vec<DomainRule>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            node: String::new(),
            isp: String::new(),
            port: 10808,
            isp_port: 10809,
            tun: false,
            codex_isp: false,
            system_proxy: false,
            clear_proxy: false,
            route_mode: rule_mode(),
            bypass: None,
            accept_insecure: false,
            apps: Vec::new(),
            domains: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppRule {
    pub path: String,
    pub target: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DomainRule {
    pub suffix: String,
    pub target: String,
    #[serde(default = "suffix_kind")]
    pub kind: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
}
fn rule_mode() -> String {
    "rule".into()
}
fn suffix_kind() -> String {
    "suffix".into()
}
fn enabled() -> bool {
    true
}
