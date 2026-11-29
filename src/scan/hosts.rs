use super::Ctx;
use crate::{
    model::{ActionKind, Finding, Module, Severity},
    paths, util,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

pub const BEGIN: &str = "# >>> ThodCleaner blocklist >>>";
pub const END: &str = "# <<< ThodCleaner blocklist <<<";

#[derive(Clone, Debug, Default)]
pub struct HostsEntry {
    pub line: usize,
    pub ip: String,
    pub domain: String,
    pub text: String,
    pub managed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct HostsState {
    pub path: PathBuf,
    pub exists: bool,
    pub text: String,
    pub entries: Vec<HostsEntry>,
    pub managed: usize,
    pub backups: Vec<PathBuf>,
    pub last_backup: String,
    pub readable: bool,
    pub error: String,
}

pub fn read_state() -> HostsState {
    let path = paths::hosts_path();
    let mut state = HostsState {
        path: path.clone(),
        ..Default::default()
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            state.error = format!("Не удалось прочитать HOSTS: {e}");
            return state;
        }
    };
    state.exists = true;
    state.readable = true;
    state.text = String::from_utf8_lossy(&bytes).into_owned();
    let mut managed = false;
    for (index, line) in state.text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == BEGIN {
            managed = true;
            continue;
        }
        if trimmed == END {
            managed = false;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for domain in parts {
            if domain.starts_with('#') {
                break;
            }
            state.entries.push(HostsEntry {
                line: index + 1,
                ip: ip.to_string(),
                domain: domain.trim_end_matches('.').to_lowercase(),
                text: trimmed.to_string(),
                managed,
            });
        }
    }
    state.managed = state.entries.iter().filter(|e| e.managed).count();
    state.backups = list_backups();
    state.last_backup = state
        .backups
        .first()
        .map(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    state
}

pub fn list_backups() -> Vec<PathBuf> {
    let dir = crate::paths::Paths::resolve()
        .map(|p| p.hosts_backups)
        .unwrap_or_default();
    let Ok(items) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = items
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("bak"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    files.reverse();
    files
}

pub fn backup(paths: &paths::Paths) -> Result<PathBuf, String> {
    let hosts = paths::hosts_path();
    if !hosts.exists() {
        return Err("Файл HOSTS не найден.".into());
    }
    let stamp = util::now_local().format("%Y%m%d-%H%M%S");
    let target = paths.hosts_backups.join(format!("hosts-{stamp}.bak"));
    std::fs::copy(&hosts, &target)
        .map_err(|e| format!("Не удалось создать резервную копию HOSTS: {e}"))?;
    Ok(target)
}

pub fn restore_latest(paths: &paths::Paths) -> Result<String, String> {
    let backups = list_backups();
    let Some(latest) = backups.first() else {
        return Err("Нет резервных копий HOSTS.".into());
    };
    let _ = backup(paths);
    std::fs::copy(latest, paths::hosts_path())
        .map_err(|e| format!("Не удалось восстановить HOSTS: {e}"))?;
    util::flush_dns();
    Ok(format!(
        "HOSTS восстановлен из {}",
        latest.file_name().and_then(|s| s.to_str()).unwrap_or("")
    ))
}

pub fn restore_file(paths: &paths::Paths, file: &Path) -> Result<(), String> {
    let _ = backup(paths);
    std::fs::copy(file, paths::hosts_path())
        .map_err(|e| format!("Не удалось восстановить HOSTS: {e}"))?;
    util::flush_dns();
    Ok(())
}

fn strip_managed(text: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in text.lines() {
        if line.trim() == BEGIN {
            skip = true;
            continue;
        }
        if line.trim() == END {
            skip = false;
            continue;
        }
        if !skip {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out
}

pub fn apply(
    paths: &paths::Paths,
    domains: &[String],
    exclusions: &[String],
    max_domains: usize,
) -> Result<(usize, PathBuf), String> {
    let current = std::fs::read_to_string(paths::hosts_path())
        .map_err(|e| format!("Не удалось прочитать HOSTS: {e}"))?;
    let base = strip_managed(&current);
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    for domain in domains {
        if list.len() >= max_domains {
            break;
        }
        let domain = domain
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_lowercase();
        if !util::valid_domain(&domain) || util::is_critical_domain(&domain) {
            continue;
        }
        if exclusions
            .iter()
            .any(|x| domain == x.to_lowercase() || domain.ends_with(&format!(".{}", x.to_lowercase())))
        {
            continue;
        }
        if seen.insert(domain.clone()) {
            list.push(domain);
        }
    }
    if list.is_empty() {
        return Err("Нет доменов для блокировки. Обновите списки.".into());
    }
    let backup_file = backup(paths)?;
    let mut out = base;
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out.push_str(BEGIN);
    out.push_str("\r\n");
    out.push_str(&format!(
        "# Обновлено: {} · записей: {}\r\n",
        util::now_human(),
        list.len()
    ));
    for domain in &list {
        out.push_str("0.0.0.0 ");
        out.push_str(domain);
        out.push_str("\r\n");
    }
    out.push_str(END);
    out.push_str("\r\n");
    std::fs::write(paths::hosts_path(), out.as_bytes())
        .map_err(|e| format!("Не удалось записать HOSTS: {e}. Нужны права администратора."))?;
    util::flush_dns();
    Ok((list.len(), backup_file))
}

pub fn remove_managed(paths: &paths::Paths) -> Result<PathBuf, String> {
    let current = std::fs::read_to_string(paths::hosts_path())
        .map_err(|e| format!("Не удалось прочитать HOSTS: {e}"))?;
    if !current.contains(BEGIN) {
        return Err("Записей ThodCleaner в HOSTS нет.".into());
    }
    let backup_file = backup(paths)?;
    let base = strip_managed(&current);
    std::fs::write(paths::hosts_path(), base.as_bytes())
        .map_err(|e| format!("Не удалось записать HOSTS: {e}"))?;
    util::flush_dns();
    Ok(backup_file)
}

pub fn diff_with_latest(state: &HostsState) -> Option<(usize, usize)> {
    let latest = state.backups.first()?;
    let old = std::fs::read_to_string(latest).ok()?;
    let old_set: HashSet<String> = old
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|l| l.trim().to_lowercase())
        .collect();
    let new_set: HashSet<String> = state
        .text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|l| l.trim().to_lowercase())
        .collect();
    let added = new_set.difference(&old_set).count();
    let removed = old_set.difference(&new_set).count();
    Some((added, removed))
}

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Проверка HOSTS", "Чтение файла", 0, 2);
    let state = read_state();
    if !state.readable {
        let finding = Finding::new(Module::Hosts, "HOSTS недоступен", state.path.to_string_lossy())
            .with(
                "HOSTS",
                Severity::Info,
                state.error.clone(),
                "Файловая система",
                "Проверьте права доступа",
                ActionKind::None,
                false,
            );
        ctx.emit(finding);
        return Ok(());
    }
    let mut critical_redirects = 0;
    let mut suspicious = 0;
    let mut by_domain: HashMap<String, HashSet<String>> = HashMap::new();
    for entry in &state.entries {
        by_domain
            .entry(entry.domain.clone())
            .or_default()
            .insert(entry.ip.clone());
    }
    for entry in &state.entries {
        if ctx.cancelled() {
            return Ok(());
        }
        let ip = entry.ip.as_str();
        let local = matches!(ip, "0.0.0.0" | "127.0.0.1" | "::1" | "::");
        let critical = util::is_critical_domain(&entry.domain);
        let mut severity = Severity::Info;
        let mut reason = String::new();
        if critical && !local {
            severity = Severity::High;
            reason = format!(
                "Критический домен «{}» перенаправлен на сторонний адрес {ip}.",
                entry.domain
            );
            critical_redirects += 1;
        } else if critical && local {
            severity = Severity::High;
            reason = format!(
                "Критический домен «{}» заблокирован. Это может нарушить обновления Windows или защиту.",
                entry.domain
            );
            critical_redirects += 1;
        } else if !local {
            severity = Severity::Medium;
            reason = format!(
                "Домен «{}» перенаправлен на нестандартный адрес {ip}.",
                entry.domain
            );
            suspicious += 1;
        } else if by_domain
            .get(&entry.domain)
            .map(|ips| ips.len() > 1)
            .unwrap_or(false)
        {
            severity = Severity::Low;
            reason = format!("Для домена «{}» задано несколько адресов.", entry.domain);
            suspicious += 1;
        }
        if severity == Severity::Info {
            continue;
        }
        let mut finding = Finding::new(
            Module::Hosts,
            format!("Подозрительная запись HOSTS: {}", entry.domain),
            format!("{}:{}", state.path.display(), entry.line),
        )
        .with(
            "HOSTS",
            severity,
            reason,
            "Анализ HOSTS",
            "Проверьте строку и удалите её вручную или восстановите резервную копию",
            ActionKind::None,
            false,
        )
        .detail("Строка", entry.line.to_string())
        .detail("Адрес", entry.ip.clone())
        .detail("Домен", entry.domain.clone())
        .detail("Запись", entry.text.clone());
        if entry.managed {
            finding = finding.detail("Источник", "Блоклист ThodCleaner");
        }
        ctx.emit(finding);
    }
    if state.entries.len() > 5000 && state.managed == 0 {
        let finding = Finding::new(
            Module::Hosts,
            "Большой сторонний блоклист в HOSTS",
            state.path.to_string_lossy(),
        )
        .with(
            "HOSTS",
            Severity::Info,
            format!(
                "В файле {} записей, но они добавлены не ThodCleaner.",
                state.entries.len()
            ),
            "Анализ HOSTS",
            "Проверьте источник блоклиста",
            ActionKind::None,
            false,
        );
        ctx.emit(finding);
    }
    if !state.entries.is_empty() && critical_redirects == 0 && suspicious == 0 {
        let finding = Finding::new(
            Module::Hosts,
            "HOSTS в порядке",
            state.path.to_string_lossy(),
        )
        .with(
            "HOSTS",
            Severity::Info,
            format!(
                "Записей: {}, управляемых ThodCleaner: {}.",
                state.entries.len(),
                state.managed
            ),
            "Анализ HOSTS",
            "Действий не требуется",
            ActionKind::None,
            false,
        );
        ctx.emit(finding);
    }
    ctx.progress("Проверка HOSTS", "Готово", 2, 2);
    Ok(())
}
