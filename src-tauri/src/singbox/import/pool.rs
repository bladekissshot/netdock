//! Preload selectable transports once. Tags include the transport parameters,
//! so a refreshed subscription cannot silently select a stale server by ID.
use super::{string, Plan, Result, Snapshot, GROUP, LAYOUT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

pub(crate) const ISP_CHAIN: &str = "nd-isp-chain";

// Switch ordinary ISP traffic and the dedicated listener together.
// Strict routes pin ISP_CHAIN directly, including for DNS.
pub(crate) fn isp_selector(bypass: bool) -> Value {
    json!({"type":"selector","tag":"isp","outbounds":[ISP_CHAIN,"proxy"],
        "default":if bypass { "proxy" } else { ISP_CHAIN },
        "interrupt_exist_connections":true})
}

fn tag(prefix: &str, data: impl serde::Serialize) -> String {
    let digest = Sha256::digest(serde_json::to_vec(&data).unwrap());
    format!(
        "{prefix}-{}",
        digest[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

pub(crate) struct Pool {
    outbounds: Vec<Value>,
    proxy: BTreeMap<String, String>,
    isp: BTreeMap<String, String>,
}

impl Pool {
    // Resolve only the tags the core can report. Snapshot catalog labels are
    // sanitized, unlike the raw subscription and endpoint records.
    pub(crate) fn labels(&self, source: &Snapshot) -> BTreeMap<String, Vec<String>> {
        let mut labels = BTreeMap::new();
        let landing = source.catalog["landings"][0]["name"]
            .as_str()
            .unwrap_or("ISP 落地");
        for node in source.catalog["nodes"].as_array().into_iter().flatten() {
            let (Some(id), Some(name)) = (node["id"].as_str(), node["name"].as_str()) else {
                continue;
            };
            if let Some(tag) = self.proxy.get(id) {
                labels.insert(tag.clone(), vec![name.into()]);
            }
            if let Some(tag) = self.isp.get(id) {
                labels.insert(tag.clone(), vec![name.into(), landing.into()]);
            }
        }
        labels
    }

    pub(crate) fn new(source: &Snapshot) -> Result<Self> {
        let records: BTreeMap<_, _> = source
            .nodes
            .iter()
            .map(|r| (r.id.as_str(), &r.outbound))
            .collect();
        let mut proxy = BTreeMap::new();
        let mut isp = BTreeMap::new();
        let mut outbounds = vec![json!({"tag":"direct","type":"direct"})];
        for node in source.catalog["nodes"].as_array().ok_or(LAYOUT)? {
            let id = string(&node["id"])?;
            let mut out = (*records.get(id).ok_or(LAYOUT)?).clone();
            let name = tag("line", (id, &out));
            out["tag"] = json!(name);
            proxy.insert(id.to_owned(), name);
            outbounds.push(out);
        }
        let default = proxy
            .get(string(&source.catalog["defaultNode"])?)
            .ok_or(LAYOUT)?
            .clone();
        proxy.insert(String::new(), default);
        let mut paths = Vec::new();
        let landing = source
            .nodes
            .iter()
            .find(|n| n.id == source.landing)
            .ok_or(GROUP)?;
        for id in &source.isp {
            let mut end = landing.outbound.clone();
            end["detour"] = json!(proxy.get(id).ok_or(GROUP)?);
            let path = tag("path", (&end, landing.expected_ip));
            end["tag"] = json!(path);
            isp.insert(id.clone(), path.clone());
            paths.push(path);
            outbounds.push(end);
        }
        if paths.is_empty() {
            return Err(GROUP.into());
        }
        paths.sort();
        let auto = tag("auto", &paths);
        outbounds.push(json!({"type":"urltest","tag":auto,"outbounds":paths,"interrupt_exist_connections":false}));
        isp.insert(String::new(), auto);
        Ok(Self {
            outbounds,
            proxy,
            isp,
        })
    }

    pub(crate) fn compile(mut self, plan: &Plan) -> Result<Vec<Value>> {
        for (group, items, id) in [
            ("proxy", self.proxy, &plan.node),
            (ISP_CHAIN, self.isp, &plan.isp),
        ] {
            let selected = items.get(id).ok_or("所选线路已不存在，请重新选择")?;
            let mut tags: Vec<_> = items.values().collect();
            tags.sort();
            tags.dedup();
            self.outbounds
                .push(json!({"tag":group,"type":"selector","outbounds":tags,
                "default":selected,"interrupt_exist_connections":false}));
        }
        self.outbounds.push(isp_selector(plan.isp_bypass));
        Ok(self.outbounds)
    }

    pub(crate) fn missing(&self, running: &Value) -> Value {
        let available: HashSet<_> = running["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        let missing = |items: &BTreeMap<String, String>| {
            items
                .iter()
                .filter(|(_, v)| !available.contains(v.as_str()))
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>()
        };
        json!({"node":missing(&self.proxy),"isp":missing(&self.isp)})
    }
}

// Only selected chains require consent. An unselected line in a selector
// must never force a user to approve that line to use a verified one.
pub(crate) fn unsafe_tls(config: &Value) -> bool {
    let Some(out) = config["outbounds"].as_array() else {
        return false;
    };
    if !out
        .iter()
        .any(|o| o["type"] == "selector" && o["tag"] == "proxy")
    {
        return out.iter().any(|o| o["tls"]["insecure"] == true);
    }
    let items: BTreeMap<_, _> = out
        .iter()
        .filter_map(|o| Some((o["tag"].as_str()?, o)))
        .collect();
    let mut todo = vec!["proxy", "isp"];
    // The configured chain remains loaded (including URLTest probes) and
    // can be restored without selecting a new node or granting new consent.
    if items.contains_key(ISP_CHAIN) {
        todo.push(ISP_CHAIN);
    }
    let mut seen = HashSet::new();
    while let Some(name) = todo.pop() {
        if !seen.insert(name) {
            continue;
        }
        let Some(item) = items.get(name) else {
            return true;
        };
        if item["tls"]["insecure"] == true {
            return true;
        }
        if let Some(detour) = item["detour"].as_str() {
            todo.push(detour)
        }
        if item["type"] == "selector" {
            let Some(default) = item["default"].as_str() else {
                return true;
            };
            todo.push(default);
        } else if item["type"] == "urltest" {
            todo.extend(
                item["outbounds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            );
        }
    }
    false
}
