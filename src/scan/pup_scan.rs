use super::{autostart, uninstall, Ctx};
use crate::{
    model::{Finding, Module},
    pup::{self, PupCandidate},
    store,
};
use std::collections::HashSet;

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Проверка рекламного ПО", "Загрузка базы", 0, 4);
    let entries = store::pup_entries(ctx.db)?;
    if entries.is_empty() {
        ctx.error("База нежелательных программ пуста. Обновите базы в настройках.");
        return Ok(());
    }
    let exclusions = ctx.settings.exclusions_normalized();

    ctx.progress("Проверка рекламного ПО", "Установленные программы", 1, 4);
    let apps = uninstall::installed_apps();
    let mut candidates = Vec::new();
    for app in &apps {
        if app.update || app.system_component {
            continue;
        }
        candidates.push(PupCandidate {
            kind: "Программа".into(),
            name: app.name.clone(),
            publisher: app.publisher.clone(),
            path: app.location.clone(),
            location: app.location.clone(),
            uninstall: app.uninstall.clone(),
            quiet_uninstall: app.quiet_uninstall.clone(),
            key: app.key.clone(),
            msix: app.is_msix,
            ..Default::default()
        });
    }

    ctx.progress("Проверка рекламного ПО", "Автозагрузка и службы", 2, 4);
    let autostart_entries = autostart::collect();
    for entry in &autostart_entries {
        if entry.flagged {
            continue;
        }
        let kind = match entry.kind.as_str() {
            "Служба" => "Служба",
            "Задание" => "Задание",
            _ => "Автозапуск",
        };
        candidates.push(PupCandidate {
            kind: kind.into(),
            name: entry.name.clone(),
            path: entry.path.clone(),
            registry: entry.location.clone(),
            service: if kind == "Служба" {
                entry
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            },
            task: if kind == "Задание" {
                entry
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            },
            ..Default::default()
        });
    }

    ctx.progress("Проверка рекламного ПО", "Запущенные процессы", 3, 4);
    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();
    let mut seen = HashSet::new();
    for process in sys.processes().values() {
        let Some(exe) = process.exe() else {
            continue;
        };
        let path = exe.to_string_lossy().into_owned();
        if path.is_empty() || !seen.insert(path.to_lowercase()) {
            continue;
        }
        if !crate::util::is_user_writable(exe) && !path.to_lowercase().contains("\\program files") {
            continue;
        }
        candidates.push(PupCandidate {
            kind: "Процесс".into(),
            name: process.name().to_string_lossy().into_owned(),
            path,
            ..Default::default()
        });
    }

    let findings = pup::detect(&candidates, &entries, ctx.settings.policy, &exclusions);
    ctx.outcome.scanned_objects += candidates.len() as u64;
    for mut finding in findings {
        if ctx.cancelled() {
            return Ok(());
        }
        finding.module = Module::Pup;
        finding.safe = false;
        ctx.emit(finding);
    }
    ctx.progress("Проверка рекламного ПО", "Готово", 4, 4);
    Ok(())
}
