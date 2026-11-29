use crate::{
    model::{category_ru, status_severity, ActionKind, Finding, Module, Policy, Severity},
    util,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PupEntry {
    pub id: String,
    pub name: String,
    pub alt: Vec<String>,
    pub publisher: Vec<String>,
    pub category: String,
    pub status: String,
    pub risk: String,
    pub description: String,
    pub files: Vec<String>,
    pub paths: Vec<String>,
    pub hashes: Vec<String>,
    pub certs: Vec<String>,
    pub services: Vec<String>,
    pub tasks: Vec<String>,
    pub registry: Vec<String>,
    pub domains: Vec<String>,
    pub removal: String,
    pub sources: Vec<String>,
    pub updated: String,
    pub confidence: u8,
}

impl PupEntry {
    pub fn confirmed(&self) -> bool {
        matches!(
            self.status.as_str(),
            "ConfirmedMalware" | "ConfirmedAdware" | "ConfirmedPup"
        )
    }

    pub fn suppressed(&self) -> bool {
        matches!(self.status.as_str(), "Legitimate" | "Exclusion")
    }
}

#[derive(Clone, Debug, Default)]
pub struct PupCandidate {
    pub kind: String,
    pub name: String,
    pub publisher: String,
    pub path: String,
    pub location: String,
    pub registry: String,
    pub service: String,
    pub task: String,
    pub uninstall: String,
    pub quiet_uninstall: String,
    pub key: String,
    pub msix: bool,
}

pub fn detect(
    candidates: &[PupCandidate],
    entries: &[PupEntry],
    policy: Policy,
    exclusions: &[String],
) -> Vec<Finding> {
    let allowed: Vec<String> = entries
        .iter()
        .filter(|e| e.suppressed())
        .map(|e| e.name.clone())
        .collect();
    let mut findings = Vec::new();
    for candidate in candidates {
        let hay = format!(
            "{} {} {} {}",
            candidate.name, candidate.publisher, candidate.path, candidate.location
        )
        .to_lowercase();
        if exclusions
            .iter()
            .any(|x| !x.is_empty() && hay.contains(&x.to_lowercase()))
        {
            continue;
        }
        if allowed
            .iter()
            .any(|name| util::contains_name(&candidate.name, name))
        {
            continue;
        }
        if candidate.publisher.to_lowercase().contains("microsoft")
            && !candidate.name.to_lowercase().contains("toolbar")
        {
            continue;
        }
        if candidate.path.to_lowercase().contains("\\windows\\system32\\")
            && !candidate.kind.eq_ignore_ascii_case("Служба")
        {
            continue;
        }

        let mut best: Option<(&PupEntry, u8, Vec<&'static str>)> = None;
        for entry in entries {
            if entry.suppressed() {
                continue;
            }
            let (score, reasons) = score(candidate, entry);
            if score < policy.threshold() {
                continue;
            }
            if best.as_ref().map(|b| score > b.1).unwrap_or(true) {
                best = Some((entry, score, reasons));
            }
        }
        let Some((entry, score, reasons)) = best else {
            continue;
        };

        let mut severity = status_severity(&entry.status);
        if entry.status == "PotentialPup" && score < 70 {
            severity = Severity::Low;
        }
        let action = match candidate.kind.as_str() {
            "Программа" if !candidate.uninstall.is_empty() || candidate.msix => ActionKind::Uninstall,
            "Служба" => ActionKind::DisableService,
            "Задание" => ActionKind::DisableTask,
            "Автозапуск" => ActionKind::DisableAutostart,
            _ => ActionKind::None,
        };
        let safe = entry.confirmed()
            && score >= 85
            && matches!(action, ActionKind::DisableAutostart | ActionKind::DisableTask);
        let reason = if reasons.is_empty() {
            format!("Совпадение с записью базы «{}».", entry.name)
        } else {
            format!(
                "Совпадение с записью базы «{}»: {}.",
                entry.name,
                reasons.join(", ")
            )
        };
        let mut finding = Finding::new(
            Module::Pup,
            format!("{}: {}", candidate.kind, candidate.name),
            if candidate.path.is_empty() {
                candidate.location.clone()
            } else {
                candidate.path.clone()
            },
        )
        .with(
            category_ru(&entry.status),
            severity,
            reason,
            format!("База ThodCleaner · {}", entry.id),
            if action == ActionKind::Uninstall {
                "Удалить программу через менеджер удаления".to_string()
            } else if action == ActionKind::None {
                "Проверить вручную и удалить связанные компоненты".to_string()
            } else {
                format!("{} — безопасно и обратимо", action.label())
            },
            action,
            safe,
        )
        .detail("Запись базы", entry.name.clone())
        .detail("Тип", candidate.kind.clone())
        .detail("Уверенность", format!("{score}%"))
        .detail("Статус", category_ru(&entry.status))
        .detail("Описание", entry.description.clone());
        if !candidate.publisher.is_empty() {
            finding = finding.detail("Издатель", candidate.publisher.clone());
        }
        if !candidate.uninstall.is_empty() {
            finding = finding.detail("Команда удаления", candidate.uninstall.clone());
        }
        if !entry.removal.is_empty() {
            finding = finding.detail("Рекомендация базы", entry.removal.clone());
        }
        if !entry.sources.is_empty() {
            finding = finding.detail("Источники", entry.sources.join(" · "));
        }
        finding.confidence = score;
        finding.payload = match candidate.kind.as_str() {
            "Программа" => serde_json::json!({
                "kind": "program",
                "name": candidate.name,
                "command": candidate.uninstall,
                "quiet": candidate.quiet_uninstall,
                "key": candidate.key,
                "msix": candidate.msix,
                "location": candidate.location,
            }),
            "Служба" => serde_json::json!({
                "kind": "service",
                "name": candidate.service,
                "path": candidate.path,
            }),
            "Задание" => serde_json::json!({
                "kind": "task",
                "name": candidate.task,
                "path": candidate.path,
            }),
            "Автозапуск" => serde_json::json!({
                "kind": "autostart",
                "name": candidate.name,
                "key": candidate.registry,
            }),
            _ => serde_json::json!({
                "kind": "process",
                "name": candidate.name,
                "path": candidate.path,
            }),
        };
        findings.push(finding);
    }
    findings
}

fn score(candidate: &PupCandidate, entry: &PupEntry) -> (u8, Vec<&'static str>) {
    let mut score: i32 = 0;
    let mut reasons = Vec::new();
    let name = util::normalize_name(&candidate.name);
    let entry_name = util::normalize_name(&entry.name);
    if !entry_name.is_empty() && name == entry_name {
        score += 55;
        reasons.push("точное название");
    } else if !entry_name.is_empty() && name.contains(&entry_name) {
        score += 45;
        reasons.push("название");
    } else if entry.alt.iter().any(|a| {
        let n = util::normalize_name(a);
        !n.is_empty() && (name == n || name.contains(&n))
    }) {
        score += 42;
        reasons.push("альтернативное название");
    }

    let publisher = util::normalize_name(&candidate.publisher);
    if !publisher.is_empty()
        && entry
            .publisher
            .iter()
            .any(|p| util::normalize_name(p) == publisher || publisher.contains(&util::normalize_name(p)))
    {
        score += 25;
        reasons.push("издатель");
    }

    let hay = format!("{} {}", candidate.path, candidate.location).to_lowercase();
    if !hay.trim().is_empty()
        && entry
            .paths
            .iter()
            .any(|p| !p.is_empty() && hay.contains(&p.to_lowercase()))
    {
        score += 20;
        reasons.push("путь установки");
    }

    let file = candidate
        .path
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if !file.is_empty()
        && entry
            .files
            .iter()
            .any(|f| f.to_lowercase() == file || f.to_lowercase() == format!("{file}.exe"))
    {
        score += 25;
        reasons.push("известный файл");
    }

    if !candidate.service.is_empty()
        && entry
            .services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&candidate.service))
    {
        score += 20;
        reasons.push("служба");
    }
    if !candidate.task.is_empty()
        && entry
            .tasks
            .iter()
            .any(|t| util::contains_name(&candidate.task, t))
    {
        score += 18;
        reasons.push("задание планировщика");
    }
    if !candidate.registry.is_empty()
        && entry
            .registry
            .iter()
            .any(|r| candidate.registry.to_lowercase().contains(&r.to_lowercase()))
    {
        score += 12;
        reasons.push("запись реестра");
    }

    if entry.confirmed() {
        score += 18;
    } else if entry.status == "Bloatware" {
        score += 10;
    } else if entry.status == "PotentialPup" {
        score += 4;
    }
    if entry.confidence > 0 && entry.confidence < 70 {
        score -= 10;
    }
    if candidate.kind == "Программа" && candidate.uninstall.is_empty() && !candidate.msix {
        score -= 8;
    }
    (score.clamp(0, 100) as u8, reasons)
}

pub fn parse_database(bytes: &[u8]) -> Result<(String, Vec<PupEntry>), String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("Некорректный JSON базы: {e}"))?;
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or("В базе нет поля version")?
        .to_string();
    let entries: Vec<PupEntry> = serde_json::from_value(
        value
            .get("entries")
            .cloned()
            .ok_or("В базе нет массива entries")?,
    )
    .map_err(|e| format!("Ошибка записей базы: {e}"))?;
    if entries.is_empty() {
        return Err("База не содержит записей".into());
    }
    let mut ids = std::collections::HashSet::new();
    for entry in &entries {
        if entry.id.is_empty() || entry.name.is_empty() {
            return Err("В базе есть записи без id или name".into());
        }
        if !ids.insert(entry.id.clone()) {
            return Err(format!("Дублирующийся id в базе: {}", entry.id));
        }
    }
    Ok((version, entries))
}
