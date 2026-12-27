//! Steam may retain the previous loopback proxy even after Windows switches
//! to WinINet. Both listeners and TUN need the same download-safe policy.
use super::Plan;
use serde_json::{json, Value};

#[cfg(target_os = "macos")]
pub(super) const CLIENT: &str = r"(?i)(^|/)(steam_osx|steamwebhelper|Steam Helper( \([a-z]+\))?)$";
#[cfg(target_os = "macos")]
const SERVICE: &str = r"(?i)(^|/)com\.valvesoftware\.steam\.ipcserver$";
#[cfg(windows)]
pub(super) const CLIENT: &str = r"(?i)(^|[\\/])steam(webhelper)?\.exe$";
#[cfg(windows)]
const SERVICE: &str = r"(?i)(^|[\\/])steamservice\.exe$";

// Positive matches only. No wildcard for Steam's parent domains, shared
// CDNs, user content, or IP/port ranges. New download hosts default DIRECT.
const WEB: &[&str] = &[
    "steampowered.com",
    "www.steampowered.com",
    "store.steampowered.com",
    "checkout.steampowered.com",
    "login.steampowered.com",
    "help.steampowered.com",
    "api.steampowered.com",
    "steamcommunity.com",
    "www.steamcommunity.com",
    "community.steampowered.com",
    "chat.steampowered.com",
    "store.steamstatic.com",
    "community.steamstatic.com",
    "store.fastly.steamstatic.com",
    "community.fastly.steamstatic.com",
    "store.akamai.steamstatic.com",
    "community.akamai.steamstatic.com",
];
const CM: &str = r"(?i)^(cm[p]?|ext)[0-9]+-[a-z0-9-]+\.steamserver\.net$";

// Defense in depth for a proxy CONNECT with no process attribution. Include
// the domestic mirrors from Steam's content and bootstrap logs, not the
// entire shared CDN. The client fallback does not depend on this list.
const DOWNLOAD: &[&str] = &[
    "steamcontent.com",
    "steampipe.akamaized.net",
    "steamcdn-a.akamaihd.net",
    "steampipe-kr.akamaized.net",
    "steampipe-partner.akamaized.net",
    "st.dl.eccdnx.com",
    "dl.steam.clngaa.com",
    "xz.pphimalayanrt.com",
    "steampowered.com.8686c.com",
    "st.dl.bscstorage.net",
    "st.dl.pinyuncloud.com",
    "steamstatic.com.8686c.com",
    "lv.queniujq.cn",
    "client-update.queniuqe.com",
    "client-update.steamstatic.com",
    "client-update.akamai.steamstatic.com",
    "client-update.fastly.steamstatic.com",
    "cdn.cloudflare.steamstatic.com",
    "cdn.steamstatic.com",
    "client-download.steampowered.com",
    "content.steampowered.com",
];

const INVALID: &str = "无法安装 Steam 下载直连规则";

pub(super) fn install(cfg: &mut Value, plan: &Plan) -> Result<(), String> {
    let local = super::import::direct_resolver(cfg)
        .and_then(|s| s["tag"].as_str())
        .ok_or(INVALID)?
        .to_owned();
    cfg["dns"]["rules"]
        .as_array_mut()
        .ok_or(INVALID)?
        .insert(0, json!({"domain_suffix": DOWNLOAD, "server":local}));
    cfg["route"]["find_process"] = json!(true);
    let live = cfg["route"]["rule_set"]
        .as_array()
        .is_some_and(|a| a.iter().any(|s| s["tag"] == super::import::live::DIRECT));
    let rules = cfg["route"]["rules"].as_array_mut().ok_or(INVALID)?;
    // Keep gateway DNS, private VPN exclusions and UDP re-entry protection
    // ahead of all shortcuts. Steam must finish before the TUN allowlist.
    let at = rules
        .iter()
        .position(|r| {
            if plan.tun {
                r["action"] == "reject"
                    && r["method"] == "drop"
                    && r["inbound"] == json!(["app-tun"])
            } else {
                r["action"] == "hijack-dns"
            }
        })
        .ok_or(INVALID)?
        + 1;
    let mut policy = vec![
        json!({"inbound":["normal","wininet"],"domain_suffix":DOWNLOAD,"outbound":"direct"}),
        json!({"process_path_regex":[SERVICE],"outbound":"direct"}),
        json!({"process_path_regex":[CLIENT],"ip_is_private":true,"outbound":"direct"}),
    ];
    // Direct mode only applies to the explicit ordinary listener.
    if live {
        policy.push(json!({"inbound":["normal"],"process_path_regex":[CLIENT],"rule_set":[super::import::live::DIRECT],"outbound":"direct"}));
    } else if plan.route_mode == "direct" {
        policy
            .push(json!({"inbound":["normal"],"process_path_regex":[CLIENT],"outbound":"direct"}));
    }
    policy.extend([
        // Only inspect IP destinations. A named CONNECT already identifies
        // the server. Never infer a login connection from a port alone.
        json!({"type":"logical","mode":"and","rules":[
            {"process_path_regex":[CLIENT],"port":[80,443],"port_range":["27015:27050"]},
            {"domain_regex":[".+"],"invert":true}
        ],"action":"sniff","sniffer":["http","tls","quic"],"timeout":"500ms"}),
        json!({"process_path_regex":[CLIENT],"domain":WEB,"domain_regex":[CM],
            "network":"udp","port":443,"action":"reject"}),
        json!({"process_path_regex":[CLIENT],"domain":WEB,"domain_regex":[CM],
            "network":"tcp","outbound":"proxy"}),
        json!({"process_path_regex":[CLIENT],"outbound":"direct"}),
    ]);
    rules.splice(at..at, policy);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    #[test]
    fn only_steam_client_binaries_and_specific_hosts_can_use_proxy() {
        let client = Regex::new(CLIENT).unwrap();
        let service = Regex::new(SERVICE).unwrap();
        #[cfg(windows)]
        {
            assert!(client.is_match(r"D:\steam\Steam.exe"));
            assert!(client.is_match(r"D:\steam\bin\cef\cef.win64\steamwebhelper.exe"));
            assert!(service.is_match(r"C:\Program Files (x86)\Common Files\Steam\SteamService.exe"));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(client.is_match("/Applications/Steam.app/Contents/MacOS/steam_osx"));
            assert!(client.is_match("/Steam Helper.app/Contents/MacOS/Steam Helper (Renderer)"));
            assert!(service
                .is_match("/Library/PrivilegedHelperTools/com.valvesoftware.steam.ipcserver"));
            assert!(!client.is_match("/steamapps/common/Game.app/Contents/MacOS/Game"));
        }
        for name in [
            "steamservice.exe",
            "othersteam.exe",
            "steamcmd.exe",
            r"D:\Steam\steamapps\common\Game\game.exe",
        ] {
            assert!(!client.is_match(name));
        }
        let cm = Regex::new(CM).unwrap();
        assert!(cm.is_match("cmp2-hkg1.steamserver.net"));
        assert!(!cm.is_match("cmp2-hkg1.steamserver.net.example.org"));
        assert!(!cm.is_match("cache1-hkg1.steamserver.net"));
        assert!(DOWNLOAD
            .iter()
            .all(|name| !WEB.contains(name) && !cm.is_match(name)));
    }

    #[test]
    fn downloads_and_process_fallback_precede_general_rules_even_without_tun() {
        let mut cfg = json!({"dns":{"servers":[{"type":"https","tag":"local"}],
            "rules":[{"server":"remote"}]},"route":{"rules":[
            {"action":"hijack-dns"}, {"inbound":["normal"],"outbound":"proxy"}]}});
        install(&mut cfg, &Plan::default()).unwrap();
        assert_eq!(cfg["route"]["find_process"], true);
        assert_eq!(
            cfg["dns"]["rules"][0],
            json!({"domain_suffix":DOWNLOAD,"server":"local"})
        );
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[1]["domain_suffix"], json!(DOWNLOAD));
        assert_eq!(rules[1]["outbound"], "direct");
        assert_eq!(rules[2]["process_path_regex"], json!([SERVICE]));
        assert_eq!(rules[2]["outbound"], "direct");
        assert_eq!(
            rules[rules.len() - 2],
            json!({"process_path_regex":[CLIENT],"outbound":"direct"})
        );
    }
}
