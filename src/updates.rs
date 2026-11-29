use crate::{
    model::{BlocklistInfo, Settings, UpdateOutcome, WorkerEvent},
    paths::Paths,
    pup::{self, PupEntry},
    store, util,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
    },
    time::Duration,
};

pub const PUP_URL: &str = "https://raw.githubusercontent.com/ThodProd/ThodCleaner/main/data/pup-db.json";
const MAX_LINES: usize = 800_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Hosts,
    Domains,
}

struct Source {
    key: &'static str,
    title: &'static str,
    url: &'static str,
    format: Format,
}

const SOURCES: &[Source] = &[
    Source {
        key: "stevenblack",
        title: "StevenBlack Unified Hosts",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        format: Format::Hosts,
    },
    Source {
        key: "hagezi-pro",
        title: "HaGeZi Pro (реклама и трекеры)",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt",
        format: Format::Domains,
    },
    Source {
        key: "hagezi-tif",
        title: "HaGeZi Threat Intelligence",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt",
        format: Format::Domains,
    },
    Source {
        key: "oisd",
        title: "OISD Big",
        url: "https://big.oisd.nl/domainswild2",
        format: Format::Domains,
    },
    Source {
        key: "adaway",
        title: "AdAway",
        url: "https://adaway.org/hosts.txt",
        format: Format::Hosts,
    },
];

pub fn list_title(key: &str) -> &'static str {
    match key {
        "stevenblack" => "StevenBlack Unified Hosts",
        "hagezi-pro" => "HaGeZi Pro (реклама и трекеры)",
        "hagezi-tif" => "HaGeZi Threat Intelligence",
        "oisd" => "OISD Big",
        "adaway" => "AdAway",
        _ => "Другой список",
    }
}

fn version_newer(candidate: &str, stored: &str) -> bool {
    if stored.is_empty() {
        return true;
    }
    let parse = |text: &str| -> Vec<u64> {
        text.split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let a = parse(candidate);
    let b = parse(stored);
    for index in 0..a.len().max(b.len()) {
        let x = a.get(index).copied().unwrap_or(0);
        let y = b.get(index).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .connect_timeout(Duration::from_secs(20))
        .user_agent(format!("ThodCleaner/{} (+https://github.com/ThodProd/ThodCleaner)", crate::model::APP_VERSION))
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент: {e}"))
}

fn get(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .send()
        .map_err(|e| format!("{url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("{url}: HTTP {}", response.status()));
    }
    let bytes = response
        .bytes()
        .map_err(|e| format!("{url}: {e}"))?
        .to_vec();
    if bytes.is_empty() {
        return Err(format!("{url}: пустой ответ"));
    }
    Ok(bytes)
}

fn parse(text: &str, format: Format, exclusions: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines().take(MAX_LINES) {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with("//")
            || line.starts_with("@@")
        {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let candidate = match format {
            Format::Hosts => {
                let mut parts = line.split_whitespace();
                let ip = parts.next().unwrap_or("");
                if !matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
                    continue;
                }
                parts.next().unwrap_or("")
            }
            Format::Domains => line.split_whitespace().next().unwrap_or(""),
        };
        let domain = candidate
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches("||")
            .trim_end_matches('^')
            .trim_end_matches('.')
            .to_lowercase();
        if domain.is_empty() || domain.len() > 253 {
            continue;
        }
        if matches!(
            domain.as_str(),
            "localhost" | "localhost.localdomain" | "broadcasthost" | "local" | "ip6-localhost"
                | "ip6-loopback" | "0.0.0.0" | "127.0.0.1"
        ) {
            continue;
        }
        if !util::valid_domain(&domain) || util::is_critical_domain(&domain) {
            continue;
        }
        if exclusions.iter().any(|x| {
            let x = x.trim().trim_start_matches("*.").to_lowercase();
            !x.is_empty() && (domain == x || domain.ends_with(&format!(".{x}")))
        }) {
            continue;
        }
        if seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
    out
}

pub fn update_all(
    settings: &Settings,
    paths: &Paths,
    cancel: &AtomicBool,
    tx: &Sender<WorkerEvent>,
) -> UpdateOutcome {
    let mut outcome = UpdateOutcome::default();
    let conn = match store::open_db(&paths.db) {
        Ok(c) => c,
        Err(e) => {
            outcome.errors.push(e);
            return outcome;
        }
    };
    let _ = store::meta_set(&conn, "update_last_check", &util::now_human());
    let exclusions = settings.exclusions_normalized();
    let client = match client() {
        Ok(c) => c,
        Err(e) => {
            outcome.errors.push(e);
            return outcome;
        }
    };
    let mut total_bytes = 0u64;

    // 1. База нежелательных программ.
    let _ = tx.send(WorkerEvent::Log("Обновление базы программ…".into()));
    match get(&client, PUP_URL) {
        Ok(bytes) => {
            total_bytes += bytes.len() as u64;
            match pup::parse_database(&bytes) {
                Ok((version, entries)) => {
                    let stored = store::meta_get(&conn, "pup_version").unwrap_or_default();
                    if version_newer(&version, &stored) {
                        match store::replace_pups(&conn, &entries, &version, PUP_URL) {
                            Ok(()) => {
                                outcome.messages.push(format!(
                                    "База программ обновлена: версия {version}, записей {}",
                                    entries.len()
                                ));
                                outcome.pup_version = version;
                                outcome.pup_count = entries.len();
                            }
                            Err(e) => outcome.errors.push(e),
                        }
                    } else {
                        outcome.messages.push(format!(
                            "База программ актуальна: версия {stored}, записей {}",
                            store::pup_count(&conn)
                        ));
                        outcome.pup_version = stored;
                        outcome.pup_count = store::pup_count(&conn);
                    }
                    let _ = store::meta_set(&conn, "update_sha256", &util::sha256_bytes(&bytes));
                }
                Err(e) => outcome.errors.push(format!("База программ: {e}")),
            }
        }
        Err(e) => outcome
            .errors
            .push(format!("Не удалось загрузить базу программ: {e}")),
    }

    // 2. Блок-листы.
    let selection = settings.blocklists;
    for source in SOURCES {
        if cancel.load(Ordering::Relaxed) {
            outcome.errors.push("Обновление отменено.".into());
            break;
        }
        if !wanted(source.key, selection) {
            continue;
        }
        let _ = tx.send(WorkerEvent::Log(format!("Загрузка: {}", source.title)));
        match get(&client, source.url) {
            Ok(bytes) => {
                total_bytes += bytes.len() as u64;
                let text = String::from_utf8_lossy(&bytes);
                let domains = parse(&text, source.format, &exclusions);
                if domains.is_empty() {
                    outcome
                        .errors
                        .push(format!("{}: список пуст или повреждён", source.title));
                    continue;
                }
                let hash = util::sha256_bytes(&bytes);
                match store::replace_domains(&conn, source.key, &domains, source.url, &hash, true) {
                    Ok(()) => outcome.messages.push(format!(
                        "{}: {} доменов",
                        source.title,
                        util::format_count(domains.len() as u64)
                    )),
                    Err(e) => outcome
                        .errors
                        .push(format!("{}: {e}", source.title)),
                }
            }
            Err(e) => outcome
                .errors
                .push(format!("{}: {e}", source.title)),
        }
    }

    // 3. Хеши abuse.ch (необязательно, нужен ключ).
    if !settings.abusech_key.is_empty() && !cancel.load(Ordering::Relaxed) {
        let _ = tx.send(WorkerEvent::Log("Загрузка хешей abuse.ch…".into()));
        match fetch_recent_hashes(&client, &settings.abusech_key) {
            Ok(hashes) => {
                let mut added = 0usize;
                for (hash, name) in &hashes {
                    if store::add_hash(&conn, hash, name, "abuse.ch MalwareBazaar").is_ok() {
                        added += 1;
                    }
                }
                outcome.messages.push(format!(
                    "MalwareBazaar: добавлено {added} хешей, всего {}",
                    store::hash_count(&conn)
                ));
            }
            Err(e) => outcome.errors.push(format!("MalwareBazaar: {e}")),
        }
    }

    let _ = store::meta_set(&conn, "update_bytes", &total_bytes.to_string());
    let _ = store::meta_set(
        &conn,
        "update_error",
        &outcome.errors.first().cloned().unwrap_or_default(),
    );
    if !outcome.errors.is_empty() && outcome.messages.is_empty() {
        outcome.ok = false;
    } else {
        outcome.ok = true;
        let _ = store::meta_set(&conn, "pup_updated", &util::now_human());
        let _ = store::add_history(
            &conn,
            "update",
            "Обновление баз",
            &format!(
                "{} источников, {}",
                outcome.messages.len(),
                util::format_bytes(total_bytes)
            ),
            true,
        );
    }
    outcome.domains = store::domain_count(&conn);
    outcome.bytes = total_bytes;
    if outcome.pup_version.is_empty() {
        outcome.pup_version = store::meta_get(&conn, "pup_version").unwrap_or_default();
    }
    if outcome.pup_count == 0 {
        outcome.pup_count = store::pup_count(&conn);
    }
    outcome
}

fn wanted(key: &str, selection: crate::model::BlocklistSelection) -> bool {
    match key {
        "stevenblack" | "hagezi-pro" | "oisd" | "adaway" => {
            selection.ads || selection.trackers
        }
        "hagezi-tif" => selection.phishing || selection.malware || selection.pup,
        _ => false,
    }
}

fn fetch_recent_hashes(
    client: &reqwest::blocking::Client,
    key: &str,
) -> Result<Vec<(String, String)>, String> {
    let response = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .header("Auth-Key", key)
        .form(&[
            ("query", "get_recent"),
            ("selector", "time"),
            ("limit", "1000"),
        ])
        .send()
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let value: serde_json::Value = response.json().map_err(|e| e.to_string())?;
    let status = value
        .get("query_status")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if status != "ok" {
        return Err(format!("статус {status}"));
    }
    let items = value
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in items {
        let hash = item
            .get("sha256_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        if hash.len() != 64 {
            continue;
        }
        let name = item
            .get("signature")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| item.get("file_name").and_then(|v| v.as_str()))
            .unwrap_or("MalwareBazaar")
            .to_string();
        out.push((hash, name));
    }
    Ok(out)
}

pub fn blocklist_rows(conn: &rusqlite::Connection) -> Vec<BlocklistInfo> {
    store::blocklists(conn)
        .into_iter()
        .map(|row| BlocklistInfo {
            title: list_title(&row.list).to_string(),
            list: row.list,
            source: row.source,
            updated: row.updated,
            count: row.count,
            sha256: row.sha256,
            enabled: row.enabled,
        })
        .collect()
}

pub fn ensure_seed(conn: &rusqlite::Connection) {
    let _ = store::seed_pups(conn);
}

pub fn local_entries() -> Vec<PupEntry> {
    let text = include_str!("../data/pup-db.json");
    let value: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    serde_json::from_value(value.get("entries").cloned().unwrap_or_default()).unwrap_or_default()
}
