use crate::{
    model::{HistoryItem, QuarantineItem, Settings, UpdateStatus},
    paths::Paths,
    pup::PupEntry,
    util,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub fn open_db(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| format!("Не удалось открыть базу: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    init_db(&conn)?;
    Ok(conn)
}

pub fn init_db(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS pup(id TEXT PRIMARY KEY, data TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS hashes(sha256 TEXT PRIMARY KEY, name TEXT, source TEXT, updated TEXT);
         CREATE TABLE IF NOT EXISTS domains(domain TEXT NOT NULL, list TEXT NOT NULL, PRIMARY KEY(domain,list));
         CREATE INDEX IF NOT EXISTS idx_domains_list ON domains(list);
         CREATE TABLE IF NOT EXISTS blocklists(list TEXT PRIMARY KEY, source TEXT, updated TEXT, count INTEGER, sha256 TEXT, enabled INTEGER);
         CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT, kind TEXT, title TEXT, detail TEXT, ok INTEGER);
         CREATE TABLE IF NOT EXISTS quarantine(id TEXT PRIMARY KEY, original TEXT, stored TEXT, sha256 TEXT, size INTEGER, kind TEXT, reason TEXT, created TEXT, restored INTEGER);
         CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, finished TEXT, findings INTEGER, reclaimable INTEGER, summary TEXT);
         CREATE TABLE IF NOT EXISTS file_hashes(path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, sha256 TEXT);",
    )
    .map_err(|e| format!("Не удалось подготовить базу: {e}"))
}

pub fn meta_get(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}

pub fn meta_set(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn seed_pups(conn: &Connection) -> Result<(String, usize), String> {
    let text = include_str!("../data/pup-db.json");
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("Повреждена встроенная база: {e}"))?;
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .to_string();
    let entries: Vec<PupEntry> = serde_json::from_value(
        value
            .get("entries")
            .cloned()
            .unwrap_or(serde_json::Value::Array(Vec::new())),
    )
    .map_err(|e| format!("Ошибка встроенной базы: {e}"))?;
    let stored = meta_get(conn, "pup_version").unwrap_or_default();
    if stored < version {
        replace_pups(conn, &entries, &version, "Встроенная база ThodCleaner")?;
    }
    let count = pup_count(conn);
    Ok((version, count))
}

pub fn replace_pups(
    conn: &Connection,
    entries: &[PupEntry],
    version: &str,
    source: &str,
) -> Result<(), String> {
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM pup", []).map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare("INSERT OR REPLACE INTO pup(id,data) VALUES(?1,?2)")
            .map_err(|e| e.to_string())?;
        for entry in entries {
            let data = serde_json::to_string(entry).map_err(|e| e.to_string())?;
            stmt.execute(params![entry.id, data]).map_err(|e| e.to_string())?;
        }
    }
    tx.execute(
        "INSERT INTO meta(key,value) VALUES('pup_version',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![version],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO meta(key,value) VALUES('pup_updated',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![util::now_human()],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO meta(key,value) VALUES('pup_source',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![source],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn pup_count(conn: &Connection) -> usize {
    conn.query_row("SELECT COUNT(*) FROM pup", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0) as usize
}

pub fn pup_entries(conn: &Connection) -> Result<Vec<PupEntry>, String> {
    let mut stmt = conn.prepare("SELECT data FROM pup").map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(data) = row {
            if let Ok(entry) = serde_json::from_str::<PupEntry>(&data) {
                out.push(entry);
            }
        }
    }
    Ok(out)
}

pub fn add_hash(conn: &Connection, sha256: &str, name: &str, source: &str) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO hashes(sha256,name,source,updated) VALUES(?1,?2,?3,?4)",
        params![sha256.to_lowercase(), name, source, util::now_human()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn hash_count(conn: &Connection) -> usize {
    conn.query_row("SELECT COUNT(*) FROM hashes", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0) as usize
}

pub fn lookup_hash(conn: &Connection, sha256: &str) -> Option<String> {
    conn.query_row(
        "SELECT COALESCE(name,'') || '|' || COALESCE(source,'') FROM hashes WHERE sha256=?1",
        params![sha256.to_lowercase()],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn cached_hash(conn: &Connection, path: &Path, size: u64, mtime: i64) -> Option<String> {
    conn.query_row(
        "SELECT sha256 FROM file_hashes WHERE path=?1 AND size=?2 AND mtime=?3",
        params![path.to_string_lossy().to_lowercase(), size as i64, mtime],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn put_hash(
    conn: &Connection,
    path: &Path,
    size: u64,
    mtime: i64,
    sha256: &str,
) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO file_hashes(path,size,mtime,sha256) VALUES(?1,?2,?3,?4)",
        params![
            path.to_string_lossy().to_lowercase(),
            size as i64,
            mtime,
            sha256
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn replace_domains(
    conn: &Connection,
    list: &str,
    domains: &[String],
    source: &str,
    sha256: &str,
    enabled: bool,
) -> Result<(), String> {
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM domains WHERE list=?1", params![list])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare("INSERT OR IGNORE INTO domains(domain,list) VALUES(?1,?2)")
            .map_err(|e| e.to_string())?;
        for domain in domains {
            stmt.execute(params![domain, list]).map_err(|e| e.to_string())?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO blocklists(list,source,updated,count,sha256,enabled) VALUES(?1,?2,?3,?4,?5,?6)",
        params![list, source, util::now_human(), domains.len() as i64, sha256, enabled as i32],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn set_blocklist_enabled(conn: &Connection, list: &str, enabled: bool) -> Result<(), String> {
    conn.execute(
        "UPDATE blocklists SET enabled=?2 WHERE list=?1",
        params![list, enabled as i32],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn domains_for_lists(conn: &Connection, lists: &[&str]) -> Vec<String> {
    if lists.is_empty() {
        return Vec::new();
    }
    let placeholders = lists.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!("SELECT DISTINCT domain FROM domains WHERE list IN ({placeholders}) ORDER BY domain");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let values: Vec<&dyn rusqlite::ToSql> = lists.iter().map(|l| l as &dyn rusqlite::ToSql).collect();
    let Ok(rows) = stmt.query_map(values.as_slice(), |r| r.get::<_, String>(0)) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn domain_count(conn: &Connection) -> usize {
    conn.query_row("SELECT COUNT(DISTINCT domain) FROM domains", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0) as usize
}

pub struct BlocklistRow {
    pub list: String,
    pub source: String,
    pub updated: String,
    pub count: i64,
    pub sha256: String,
    pub enabled: bool,
}

pub fn blocklists(conn: &Connection) -> Vec<BlocklistRow> {
    let Ok(mut stmt) = conn.prepare("SELECT list,COALESCE(source,''),COALESCE(updated,''),COALESCE(count,0),COALESCE(sha256,''),COALESCE(enabled,0) FROM blocklists ORDER BY list") else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok(BlocklistRow {
            list: r.get(0)?,
            source: r.get(1)?,
            updated: r.get(2)?,
            count: r.get(3)?,
            sha256: r.get(4)?,
            enabled: r.get::<_, i64>(5)? != 0,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn add_history(
    conn: &Connection,
    kind: &str,
    title: &str,
    detail: &str,
    ok: bool,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO history(time,kind,title,detail,ok) VALUES(?1,?2,?3,?4,?5)",
        params![util::now_human(), kind, title, detail, ok as i32],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn history(conn: &Connection, limit: usize) -> Vec<HistoryItem> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT id,COALESCE(time,''),COALESCE(kind,''),COALESCE(title,''),COALESCE(detail,''),COALESCE(ok,0) FROM history ORDER BY id DESC LIMIT ?1",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(params![limit as i64], |r| {
        Ok(HistoryItem {
            id: r.get(0)?,
            time: r.get(1)?,
            kind: r.get(2)?,
            title: r.get(3)?,
            detail: r.get(4)?,
            ok: r.get::<_, i64>(5)? != 0,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn add_scan(conn: &Connection, outcome: &crate::model::ScanOutcome) -> Result<(), String> {
    conn.execute(
        "INSERT INTO scans(started,finished,findings,reclaimable,summary) VALUES(?1,?2,?3,?4,?5)",
        params![
            outcome.started,
            outcome.finished,
            outcome.findings.len() as i64,
            outcome.reclaimable() as i64,
            serde_json::to_string(&outcome.summary_json()).unwrap_or_default()
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn add_quarantine(conn: &Connection, item: &QuarantineItem) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO quarantine(id,original,stored,sha256,size,kind,reason,created,restored) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![item.id, item.original, item.stored, item.sha256, item.size as i64, item.kind, item.reason, item.created, item.restored as i32],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn quarantine_items(conn: &Connection) -> Vec<QuarantineItem> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT id,COALESCE(original,''),COALESCE(stored,''),COALESCE(sha256,''),COALESCE(size,0),COALESCE(kind,''),COALESCE(reason,''),COALESCE(created,''),COALESCE(restored,0) FROM quarantine ORDER BY created DESC",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok(QuarantineItem {
            id: r.get(0)?,
            original: r.get(1)?,
            stored: r.get(2)?,
            sha256: r.get(3)?,
            size: r.get::<_, i64>(4)? as u64,
            kind: r.get(5)?,
            reason: r.get(6)?,
            created: r.get(7)?,
            restored: r.get::<_, i64>(8)? != 0,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn mark_restored(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute("UPDATE quarantine SET restored=1 WHERE id=?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn remove_quarantine(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM quarantine WHERE id=?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn update_status(conn: &Connection) -> UpdateStatus {
    UpdateStatus {
        last_check: meta_get(conn, "update_last_check").unwrap_or_default(),
        last_success: meta_get(conn, "pup_updated").unwrap_or_default(),
        pup_version: meta_get(conn, "pup_version").unwrap_or_default(),
        pup_count: pup_count(conn),
        domains: domain_count(conn),
        domain_lists: blocklists(conn).iter().filter(|b| b.enabled && b.count > 0).count(),
        source: meta_get(conn, "pup_source").unwrap_or_else(|| "Встроенная база".into()),
        bytes: meta_get(conn, "update_bytes")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        integrity: meta_get(conn, "update_sha256").unwrap_or_default(),
        error: meta_get(conn, "update_error").unwrap_or_default(),
    }
}

pub fn load_settings(paths: &Paths) -> Settings {
    let Ok(data) = std::fs::read(&paths.settings) else {
        return Settings::default();
    };
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&data) else {
        return Settings::default();
    };
    for key in ["virustotal_key", "abusech_key"] {
        if let Some(text) = value.get(key).and_then(|v| v.as_str()).map(str::to_string) {
            let decoded = text
                .strip_prefix("dpapi:")
                .and_then(|t| util::dpapi_unprotect(t).ok())
                .unwrap_or_default();
            value[key] = serde_json::Value::String(decoded);
        }
    }
    serde_json::from_value(value).unwrap_or_default()
}

pub fn save_settings(paths: &Paths, settings: &Settings) -> Result<(), String> {
    let mut value = serde_json::to_value(settings).map_err(|e| e.to_string())?;
    for key in ["virustotal_key", "abusech_key"] {
        if let Some(text) = value.get(key).and_then(|v| v.as_str()).map(str::to_string) {
            if !text.is_empty() {
                let protected = util::dpapi_protect(&text)?;
                value[key] = serde_json::Value::String(format!("dpapi:{protected}"));
            }
        }
    }
    util::write_json_atomic(&paths.settings, &value)
}
