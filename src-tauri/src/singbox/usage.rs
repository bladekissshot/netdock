//! A meter belongs to a core lifetime, not a selector revision or WebView.
//! Keep only per-day aggregates on disk; connection ids never leave memory.
use super::topology;
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const FILE: &str = "traffic.sqlite3";
const STORE: &str = "本机流量统计库不可用";
const SAMPLE: &str = "未能读取本次连接计数";
type Result<T> = std::result::Result<T, &'static str>;
type Bucket = (String, String, String);

#[derive(Clone, Copy, Default)]
struct Bytes {
    up: u64,
    down: u64,
}
impl Bytes {
    fn difference(self, prev: Self) -> Self {
        Self {
            up: self.up.saturating_sub(prev.up),
            down: self.down.saturating_sub(prev.down),
        }
    }
    fn add(&mut self, b: Self) {
        self.up = self.up.saturating_add(b.up);
        self.down = self.down.saturating_add(b.down);
    }
    fn nonzero(self) -> bool {
        self.up != 0 || self.down != 0
    }
}

#[derive(Default)]
struct Baseline {
    total: Bytes,
    connections: HashMap<String, Bytes>,
}

impl Baseline {
    fn sample(&self, body: &str) -> Result<(Self, HashMap<Bucket, Bytes>)> {
        let data: Value = serde_json::from_str(body).map_err(|_| SAMPLE)?;
        let total = Bytes {
            up: data["uploadTotal"].as_u64().ok_or(SAMPLE)?,
            down: data["downloadTotal"].as_u64().ok_or(SAMPLE)?,
        };
        if total.up < self.total.up || total.down < self.total.down {
            return Err(SAMPLE);
        }
        let mut remaining = total.difference(self.total);
        let mut next = Self {
            total,
            ..Self::default()
        };
        let mut delta = HashMap::<Bucket, Bytes>::new();
        let items = match data.get("connections") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) => &[],
            _ => return Err(SAMPLE),
        };
        for c in items {
            let Some(id) = c["id"].as_str().filter(|id| !id.is_empty()) else {
                continue;
            };
            let (Some(up), Some(down)) = (c["upload"].as_u64(), c["download"].as_u64()) else {
                continue;
            };
            let b = Bytes { up, down };
            if next.connections.insert(id.into(), b).is_some() {
                return Err(SAMPLE);
            }
            let old = self.connections.get(id).copied().unwrap_or_default();
            let mut change = b.difference(old);
            // The controller reads counters concurrently with I/O. Never
            // allocate more than the kernel's aggregate delta.
            change.up = change.up.min(remaining.up);
            change.down = change.down.min(remaining.down);
            if !change.nonzero() {
                continue;
            }
            remaining = remaining.difference(change);
            let (app, host) = topology::identity(&c["metadata"]);
            let tags = c["chains"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let lane = topology::channel(topology::kind(tags));
            delta
                .entry((app, host, lane.to_owned()))
                .or_default()
                .add(change);
        }
        if remaining.nonzero() {
            delta.insert(
                (String::new(), String::new(), "unattributed".into()),
                remaining,
            );
        }
        Ok((next, delta))
    }
}

fn database(root: &Path) -> Result<Connection> {
    let file = root.join(FILE);
    if file.exists() {
        crate::bindings::check_local_file(&file).map_err(|_| STORE)?;
    }
    #[cfg(target_os = "macos")]
    if !file.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .map_err(|_| STORE)?;
    }
    let db = Connection::open(file).map_err(|_| STORE)?;
    db.busy_timeout(Duration::from_secs(2)).map_err(|_| STORE)?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
        PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS usage(
          day TEXT NOT NULL, app TEXT NOT NULL, host TEXT NOT NULL, channel TEXT NOT NULL,
          up INTEGER NOT NULL, down INTEGER NOT NULL, PRIMARY KEY(day,app,host,channel)
        ) WITHOUT ROWID;
        DELETE FROM usage WHERE day<date('now','localtime','-29 days');",
    )
    .map_err(|_| STORE)?;
    Ok(db)
}

#[derive(Default)]
pub(super) struct Meter {
    baseline: Baseline,
    db: Option<Connection>,
    day: String,
    pub(super) last: u64,
    pub(super) error: Option<&'static str>,
}

impl Meter {
    pub(super) fn collect(&mut self, root: &Path, body: std::result::Result<String, String>) {
        let result = body.map_err(|_| SAMPLE).and_then(|s| self.record(root, &s));
        self.error = result.err();
        if self.error.is_none() {
            self.last = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
        }
    }

    fn record(&mut self, root: &Path, body: &str) -> Result<()> {
        let (next, delta) = self.baseline.sample(body)?;
        if self.db.is_none() {
            self.db = Some(database(root)?);
        }
        let db = self.db.as_mut().ok_or(STORE)?;
        let day: String = db
            .query_row("SELECT date('now','localtime')", [], |r| r.get(0))
            .map_err(|_| STORE)?;
        if day != self.day || !delta.is_empty() {
            let tx = db.transaction().map_err(|_| STORE)?;
            if day != self.day {
                tx.execute("DELETE FROM usage WHERE day<date(?1,'-29 days')", [&day])
                    .map_err(|_| STORE)?;
            }
            {
                let mut save=tx.prepare_cached("INSERT INTO usage VALUES (?1,?2,?3,?4,?5,?6)
                    ON CONFLICT(day,app,host,channel) DO UPDATE SET up=up+excluded.up,down=down+excluded.down").map_err(|_|STORE)?;
                for ((app, host, lane), b) in delta {
                    save.execute(params![day, app, host, lane, b.up, b.down])
                        .map_err(|_| STORE)?;
                }
            }
            tx.commit().map_err(|_| STORE)?;
            self.day = day;
        }
        // Advance only after commit. On transient failure the next sample catches up.
        self.baseline = next;
        Ok(())
    }
}

pub(super) fn clear(root: &Path) -> Result<()> {
    let db = database(root)?;
    db.execute("DELETE FROM usage", []).map_err(|_| STORE)?;
    let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
    Ok(())
}

pub(crate) fn read(
    root: &Path,
    days: u8,
    channel: &str,
    topic: &str,
    limit: Option<usize>,
) -> Result<Value> {
    if !(1..=30).contains(&days) {
        return Err("统计天数应在 1 到 30 之间");
    }
    let path = root.join(FILE);
    let mut response = json!({"days":days,"channel":channel,"retentionDays":30,"rows":[],"count":0,
        "up":0,"down":0,"total":0,"from":null,"to":null});
    if !path.try_exists().map_err(|_| STORE)? {
        return Ok(response);
    }
    crate::bindings::check_local_file(&path).map_err(|_| STORE)?;
    let db =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_| STORE)?;
    db.busy_timeout(Duration::from_secs(2)).map_err(|_| STORE)?;
    // Keep unattributed traffic distinct from identified connections for which
    // the OS did not supply a process name or a hostname.
    let rollup = matches!(topic, "apps" | "sites");
    let unattributed = "CASE WHEN channel='unattributed' THEN channel ELSE '' END";
    let (app, host, lane) = match topic {
        "apps" => ("app", "''", unattributed),
        "sites" => ("''", "host", unattributed),
        _ => ("app", "host", "channel"),
    };
    let channels = ["proxy", "isp", "oc", "direct", "unknown", "unattributed"];
    let mut columns = String::new();
    if rollup {
        for key in channels {
            columns.push_str(&format!(",SUM(CASE WHEN channel='{key}' THEN up ELSE 0 END),SUM(CASE WHEN channel='{key}' THEN down ELSE 0 END)"));
        }
    }
    let sql = format!(
        "SELECT {app},{host},{lane},SUM(up),SUM(down),MIN(day),MAX(day){columns}
        FROM usage WHERE day BETWEEN date('now','localtime',?1) AND date('now','localtime')
          AND (?2='all' OR channel=?2)
        GROUP BY 1,2,3 ORDER BY SUM(up)+SUM(down) DESC,1,2,3"
    );
    let mut stmt = db.prepare(&sql).map_err(|_| STORE)?;
    let mut cursor = stmt
        .query(params![format!("-{} days", days - 1), channel])
        .map_err(|_| STORE)?;
    let mut rows = Vec::new();
    let mut total = Bytes::default();
    let mut count = 0usize;
    let mut first = None::<String>;
    let mut last = None::<String>;
    while let Some(row) = cursor.next().map_err(|_| STORE)? {
        let up = row.get::<_, u64>(3).map_err(|_| STORE)?;
        let down = row.get::<_, u64>(4).map_err(|_| STORE)?;
        let a: String = row.get(5).map_err(|_| STORE)?;
        let b: String = row.get(6).map_err(|_| STORE)?;
        if first.as_ref().is_none_or(|s| s > &a) {
            first = Some(a)
        }
        if last.as_ref().is_none_or(|s| s < &b) {
            last = Some(b)
        }
        total.add(Bytes { up, down });
        count += 1;
        if limit.is_some_and(|max| count > max) {
            continue;
        }
        let app: String = row.get(0).map_err(|_| STORE)?;
        let host: String = row.get(1).map_err(|_| STORE)?;
        let lane: String = row.get(2).map_err(|_| STORE)?;
        let mut item = json!({"app":app,"host":host,"channel":if lane.is_empty(){channel}else{&lane},
            "up":up,"down":down,"total":up+down});
        if rollup {
            let mut breakdown = json!({});
            for (i, key) in channels.iter().enumerate() {
                let u: u64 = row.get(7 + 2 * i).map_err(|_| STORE)?;
                let d: u64 = row.get(8 + 2 * i).map_err(|_| STORE)?;
                if u + d > 0 {
                    breakdown[*key] = json!({"up":u,"down":d,"total":u+d});
                }
            }
            item["byChannel"] = breakdown;
        }
        rows.push(item);
    }
    response["rows"] = Value::Array(rows);
    response["count"] = json!(count);
    response["up"] = json!(total.up);
    response["down"] = json!(total.down);
    response["total"] = json!(total.up + total.down);
    response["from"] = json!(first);
    response["to"] = json!(last);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn connection(id: &str, chain: Value, up: u64, down: u64) -> Value {
        json!({"id":id,"metadata":{"processPath":"/private/user/client.exe","host":"Site.Invalid."},
            "upload":up,"download":down,"chains":chain})
    }
    fn snapshot(up: u64, down: u64, connections: Value) -> String {
        json!({"uploadTotal":up,"downloadTotal":down,"connections":connections}).to_string()
    }
    #[test]
    fn increment_once_keep_short_connections_and_aggregate_across_restarts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut meter = Meter::default();
        let first = snapshot(
            10,
            100,
            json!([connection("a", json!(["line-x", "proxy"]), 10, 100)]),
        );
        meter.record(&root, &first).unwrap();
        meter.record(&root, &first).unwrap();
        assert!(meter.record(&root, "broken").is_err());
        let second = snapshot(
            19,
            400,
            json!([
                connection("a", json!(["line-x", "proxy"]), 15, 180),
                connection("b", json!(["path-x", "nd-isp-chain", "isp"]), 2, 210)
            ]),
        );
        meter.record(&root, &second).unwrap();
        meter.record(&root, &snapshot(24, 405, json!([]))).unwrap();
        let summary = read(&root, 1, "all", "stats", None).unwrap();
        assert_eq!(summary["total"], 429);
        assert_eq!(summary["count"], 3);
        assert!(!summary.to_string().contains("private"));
        assert_eq!(
            read(&root, 1, "unattributed", "stats", None).unwrap()["total"],
            22
        );
        assert_eq!(
            read(&root, 1, "isp", "sites", None).unwrap()["rows"][0]["host"],
            "site.invalid"
        );
        assert_eq!(
            read(&root, 1, "proxy", "apps", None).unwrap()["rows"][0]["app"],
            "client.exe"
        );
        let apps = read(&root, 1, "all", "apps", None).unwrap();
        assert_eq!(apps["rows"][0]["byChannel"]["proxy"]["total"], 195);
        assert_eq!(apps["rows"][0]["byChannel"]["isp"]["total"], 212);
        assert_eq!(apps["rows"][1]["channel"], "unattributed");
        drop(meter);
        let mut next = Meter::default();
        next.record(&root, &first).unwrap();
        assert_eq!(
            read(&root, 1, "proxy", "sites", None).unwrap()["total"],
            305
        );
        clear(&root).unwrap();
        next.record(&root, &first).unwrap();
        assert_eq!(read(&root, 1, "all", "stats", None).unwrap()["total"], 0);
    }

    #[test]
    fn day_windows_limits_and_expiration() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let db = database(&root).unwrap();
        for days in [0, 6, 7, 29, 30] {
            db.execute(
                "INSERT INTO usage VALUES(date('now','localtime',?1),'app',?2,'direct',0,?3)",
                params![format!("-{days} days"), format!("site{days}"), days + 1],
            )
            .unwrap();
        }
        drop(db);
        let db = database(&root).unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM usage", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            4
        );
        assert_eq!(read(&root, 1, "all", "stats", None).unwrap()["count"], 1);
        let week = read(&root, 7, "all", "sites", Some(1)).unwrap();
        assert_eq!(week["count"], 2);
        assert_eq!(week["rows"].as_array().unwrap().len(), 1);
        assert_eq!(week["rows"][0]["host"], "site6");
        assert_eq!(week["total"], 8);
        assert_eq!(read(&root, 30, "all", "apps", None).unwrap()["count"], 1);
        assert!(read(&root, 31, "all", "apps", None).is_err());
    }
    #[test]
    fn classify_actual_exit_and_minimize_targets() {
        let s = snapshot(
            0,
            40,
            json!([
                connection("a",json!(["line-x","proxy","isp"]),0,10),
                connection("b",json!(["oc-1"]),0,10),
                connection("c",json!(["direct"]),0,10),
                {"id":"d","metadata":{"host":"https://example.test/path?secret","destinationIP":"192.0.2.1"},"upload":0,"download":10,"chains":[]}
            ]),
        );
        let (_, map) = Baseline::default().sample(&s).unwrap();
        for lane in ["proxy", "direct", "oc", "unknown"] {
            assert!(map.keys().any(|(_, _, k)| k == lane));
        }
        assert!(map.keys().any(|(_, h, _)| h == "192.0.2.1"));
        assert!(map.keys().all(|(_, h, _)| !h.contains("secret")));
    }
}
