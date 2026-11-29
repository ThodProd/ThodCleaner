use crate::{
    model::{Module, ScanOutcome, Settings, Severity},
    paths::Paths,
    util,
};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Json,
    Text,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Html => "HTML",
            Format::Json => "JSON",
            Format::Text => "Текст",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Html => "html",
            Format::Json => "json",
            Format::Text => "txt",
        }
    }
}

pub fn export(
    paths: &Paths,
    outcome: &ScanOutcome,
    settings: &Settings,
    format: Format,
) -> Result<PathBuf, String> {
    let stamp = util::now_local().format("%Y%m%d-%H%M%S");
    let file = paths
        .reports
        .join(format!("thodcleaner-{stamp}.{}", format.extension()));
    let bytes = match format {
        Format::Html => html(outcome, settings).into_bytes(),
        Format::Json => {
            let value = serde_json::json!({
                "app": crate::model::APP_NAME,
                "version": crate::model::APP_VERSION,
                "exported": util::now_iso(),
                "policy": settings.policy.label(),
                "summary": outcome.summary_json(),
                "errors": outcome.errors,
                "findings": outcome.findings,
            });
            serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?
        }
        Format::Text => text(outcome, settings).into_bytes(),
    };
    util::write_atomic(&file, &bytes)?;
    Ok(file)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn color(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "#b91c1c",
        Severity::High => "#dc2626",
        Severity::Medium => "#d97706",
        Severity::Low => "#2563eb",
        Severity::Info => "#64748b",
    }
}

fn html(outcome: &ScanOutcome, settings: &Settings) -> String {
    let mut rows = String::new();
    for finding in &outcome.findings {
        let mut details = String::new();
        for (key, value) in &finding.details {
            details.push_str(&format!(
                "<div class=\"kv\"><span>{}</span><b>{}</b></div>",
                escape(key),
                escape(value)
            ));
        }
        rows.push_str(&format!(
            "<tr><td><span class=\"dot\" style=\"background:{}\"></span>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"details\">{}</td></tr>",
            color(finding.severity),
            escape(finding.severity.label()),
            escape(&finding.title),
            escape(&finding.category),
            escape(&finding.reason),
            escape(&finding.recommendation),
            details
        ));
    }
    let mut modules = String::new();
    for module in Module::ALL {
        let count = outcome.count(module);
        if count == 0 && module == Module::System {
            continue;
        }
        modules.push_str(&format!(
            "<div class=\"metric\"><b>{count}</b><span>{}</span></div>",
            escape(module.label())
        ));
    }
    let errors = if outcome.errors.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"errors\"><h3>Ошибки и предупреждения</h3><ul>{}</ul></div>",
            outcome
                .errors
                .iter()
                .map(|e| format!("<li>{}</li>", escape(e)))
                .collect::<String>()
        )
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>ThodCleaner — отчёт</title>
<style>
:root{{color-scheme:light dark}}
body{{font-family:"Segoe UI",system-ui,sans-serif;margin:0;background:#eef2f8;color:#0f172a}}
main{{max-width:1180px;margin:0 auto;padding:32px}}
header{{display:flex;align-items:center;gap:16px;margin-bottom:24px}}
.logo{{width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#3b82f6,#22c55e);display:grid;place-items:center;color:#fff;font-weight:700;font-size:22px}}
h1{{font-size:24px;margin:0}}
h2{{font-size:18px;margin:28px 0 12px}}
.sub{{color:#5b6b82;font-size:14px}}
.card{{background:#fff;border:1px solid #dde4ef;border-radius:16px;padding:20px;box-shadow:0 8px 24px rgba(15,23,42,.06)}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:16px 0}}
.metric{{background:#f6f8fc;border:1px solid #e3e9f3;border-radius:12px;padding:14px}}
.metric b{{display:block;font-size:24px}}
.metric span{{color:#5b6b82;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #e6ecf5;vertical-align:top}}
th{{color:#5b6b82;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
.dot{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px}}
.details{{max-width:320px}}
.kv{{display:flex;gap:8px;font-size:12px;color:#475569}}
.kv span{{color:#7b8798;min-width:110px}}
.errors{{margin-top:20px;background:#fff7ed;border:1px solid #fed7aa;border-radius:12px;padding:16px}}
.errors h3{{margin:0 0 8px;font-size:15px}}
@media(prefers-color-scheme:dark){{body{{background:#0b0e13;color:#e8edf5}}.card{{background:#141a23;border-color:#232c3a}}.metric{{background:#18202b;border-color:#232c3a}}th,td{{border-color:#232c3a}}.sub,.metric span{{color:#8a97ab}}.kv{{color:#a9b4c6}}.errors{{background:#2a1e12;border-color:#5a3a18}}}}
</style></head><body><main>
<header><div class="logo">TC</div><div><h1>ThodCleaner — отчёт о проверке</h1>
<div class="sub">{started} — {finished} · длительность {duration} · режим «{policy}» · версия {version}</div></div></header>
<div class="card">
<div class="metrics">
<div class="metric"><b>{findings}</b><span>Найдено объектов</span></div>
<div class="metric"><b>{reclaimable}</b><span>Можно освободить</span></div>
<div class="metric"><b>{critical}</b><span>Критичных</span></div>
<div class="metric"><b>{files}</b><span>Проверено файлов</span></div>
<div class="metric"><b>{programs}</b><span>Программ</span></div>
</div>
{modules}
</div>
<h2>Обнаруженные объекты</h2>
<div class="card"><table><thead><tr><th>Уровень</th><th>Объект</th><th>Категория</th><th>Причина</th><th>Рекомендация</th><th>Подробности</th></tr></thead>
<tbody>{rows}</tbody></table></div>
{errors}
<div class="sub" style="margin-top:24px">Отчёт сформирован ThodCleaner. Автоматические действия выполняются только после подтверждения пользователя и сопровождаются резервными копиями.</div>
</main></body></html>"#,
        started = escape(&outcome.started),
        finished = escape(&outcome.finished),
        duration = format!("{} с", outcome.duration_ms / 1000),
        policy = escape(settings.policy.label()),
        version = crate::model::APP_VERSION,
        findings = outcome.findings.len(),
        reclaimable = util::format_bytes(outcome.reclaimable()),
        critical = outcome
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
        files = util::format_count(outcome.scanned_files),
        programs = util::format_count(outcome.scanned_programs),
        modules = modules,
        rows = rows,
        errors = errors,
    )
}

fn text(outcome: &ScanOutcome, settings: &Settings) -> String {
    let mut out = String::new();
    out.push_str("ThodCleaner — отчёт о проверке\n");
    out.push_str(&format!("Версия: {}\n", crate::model::APP_VERSION));
    out.push_str(&format!("Начало: {}\n", outcome.started));
    out.push_str(&format!("Окончание: {}\n", outcome.finished));
    out.push_str(&format!("Длительность: {} с\n", outcome.duration_ms / 1000));
    out.push_str(&format!("Режим обнаружения: {}\n", settings.policy.label()));
    out.push_str(&format!("Найдено объектов: {}\n", outcome.findings.len()));
    out.push_str(&format!(
        "Можно освободить: {}\n",
        util::format_bytes(outcome.reclaimable())
    ));
    out.push_str(&format!("Проверено файлов: {}\n", outcome.scanned_files));
    out.push_str(&format!("Программ: {}\n\n", outcome.scanned_programs));
    for module in Module::ALL {
        let count = outcome.count(module);
        if count > 0 {
            out.push_str(&format!("{}: {count}\n", module.label()));
        }
    }
    out.push_str("\n--- Объекты ---\n");
    for finding in &outcome.findings {
        out.push_str(&format!(
            "\n[{}] {}\n  Категория: {}\n  Причина: {}\n  Источник: {}\n  Рекомендация: {}\n",
            finding.severity.label(),
            finding.title,
            finding.category,
            finding.reason,
            finding.source,
            finding.recommendation
        ));
        if !finding.object.is_empty() {
            out.push_str(&format!("  Объект: {}\n", finding.object));
        }
        for (key, value) in &finding.details {
            out.push_str(&format!("  {key}: {value}\n"));
        }
    }
    if !outcome.errors.is_empty() {
        out.push_str("\n--- Ошибки ---\n");
        for error in &outcome.errors {
            out.push_str(&format!("- {error}\n"));
        }
    }
    out
}
