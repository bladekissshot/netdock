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
    pub routing: Option<Routing>,
    // Absorb obsolete flags without using them as routing instructions.
    #[serde(default, skip_serializing, rename = "codexIsp")]
    pub legacy_isp: bool,
    #[serde(default, skip_serializing, rename = "codexApi")]
    pub legacy_api: bool,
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
            routing: Some(Routing::default()),
            legacy_isp: false,
            legacy_api: false,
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

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Routing {
    pub linked: Link,
    pub pin_isp_sites: bool,
    pub allow_switch: bool,
    pub region: String,
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Link {
    #[default]
    Normal,
    Isp,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Exit {
    #[default]
    Normal,
    Isp,
    Direct,
    Oc,
    Block,
    Linked,
    Rules,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    #[default]
    Early,
    After,
    Both,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Resolver {
    #[default]
    Inherit,
    Exit,
    Local,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRule {
    pub name: String,
    pub enabled: bool,
    pub target: Exit,
    pub process: Vec<String>,
    pub process_regex: Vec<String>,
    pub isp_process_regex: Vec<String>,
    pub domain: Vec<String>,
    pub suffix: Vec<String>,
    pub regex: Vec<String>,
    pub cidr: Vec<String>,
    pub inbound: Vec<String>,
    pub network: String,
    pub ports: Vec<u16>,
    pub stage: Stage,
    pub dns: Resolver,
    pub shared_dns: bool,
    pub strict: bool,
    pub private_direct: bool,
    pub reject_quic: bool,
    pub sniff: bool,
    pub sniff_ranges: Vec<String>,
    pub direct_mode: bool,
}

impl Exit {
    // Shared wire names for imported rows, simple user rules and compound rules.
    pub fn tag(self) -> Option<&'static str> {
        match self {
            Self::Normal => Some("proxy"),
            Self::Isp => Some("isp"),
            Self::Direct => Some("direct"),
            Self::Linked => Some("nd-provider"),
            Self::Oc | Self::Rules | Self::Block => None,
        }
    }
}
impl Plan {
    pub fn region(&self) -> Option<[u8; 2]> {
        self.routing.as_ref()?.region.as_bytes().try_into().ok()
    }
    #[cfg(any(windows, test))]
    pub fn switch_enabled(&self) -> bool {
        self.routing.as_ref().is_some_and(|r| r.allow_switch) && self.linked().is_some()
    }
    pub fn policies(&self) -> &[PolicyRule] {
        self.routing
            .as_ref()
            .map(|r| r.rules.as_slice())
            .unwrap_or_default()
    }
    pub fn linked(&self) -> Option<Link> {
        let routing = self.routing.as_ref()?;
        routing
            .rules
            .iter()
            .any(|r| r.enabled && r.target == Exit::Linked)
            .then_some(routing.linked)
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub fn participants(&self) -> Result<Vec<String>, String> {
        let mut paths = Vec::new();
        for rule in self
            .policies()
            .iter()
            .filter(|r| r.enabled && r.target == Exit::Rules)
        {
            paths.extend(rule.process_regex.iter().cloned());
            for p in &rule.process {
                paths.push(super::import::pattern(p)?)
            }
        }
        if paths.is_empty() {
            paths.push("a^".into())
        }
        Ok(paths)
    }
    pub fn clear_platform_rules(&mut self) {
        self.legacy_isp = false;
        self.legacy_api = false;
        let routing = self.routing.get_or_insert_with(Default::default);
        routing.allow_switch = false;
        routing.rules.retain(|r| {
            r.process.is_empty()
                && r.process_regex.is_empty()
                && r.isp_process_regex.is_empty()
                && r.target != Exit::Linked
                && r.target != Exit::Rules
        });
    }
}
