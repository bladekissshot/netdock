use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Ipv6Mode {
    #[default]
    Auto,
    Native,
    Ipv4,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub node: String,
    pub isp: String,
    #[serde(default)]
    pub isp_bypass: bool,
    pub port: u16,
    pub isp_port: u16,
    pub tun: bool,
    #[serde(default)]
    pub ipv6_mode: Ipv6Mode,
    #[serde(default)]
    pub codex_isp: bool,
    #[serde(default)]
    pub codex_api: bool,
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
    // None is the pre-migration format: derive the ordered entries from the
    // imported template. An explicit list is the editable source thereafter.
    #[serde(default)]
    pub base_rules: Option<Vec<BaseRule>>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            node: String::new(),
            isp: String::new(),
            isp_bypass: false,
            port: 10808,
            isp_port: 10809,
            tun: false,
            ipv6_mode: Ipv6Mode::Auto,
            codex_isp: false,
            codex_api: false,
            system_proxy: false,
            clear_proxy: false,
            route_mode: rule_mode(),
            bypass: None,
            accept_insecure: false,
            apps: Vec::new(),
            domains: Vec::new(),
            base_rules: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppRule {
    #[serde(default = "enabled")]
    pub enabled: bool,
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

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BaseRule {
    pub slot: usize,
    pub kind: String,
    pub value: String,
    pub target: String,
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
