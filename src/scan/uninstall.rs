use super::Ctx;
use crate::{
    model::{ActionKind, Finding, InstalledApp, Module, Severity},
    paths, util,
};
use std::collections::HashSet;
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
};

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

pub fn installed_apps() -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let views = [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "HKLM", "64-бит"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "HKLM", "32-бит"),
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY, "HKCU", "64-бит"),
        (HKEY_CURRENT_USER, KEY_WOW64_32KEY, "HKCU", "32-бит"),
    ];
    for (hive, view, hive_name, source) in views {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(UNINSTALL, KEY_READ | view) else {
            continue;
        };
        for sub in key.enum_keys().flatten() {
            let Ok(app_key) = key.open_subkey_with_flags(&sub, KEY_READ | view) else {
                continue;
            };
            let name = string_value(&app_key, "DisplayName");
            if name.trim().is_empty() {
                continue;
            }
            let system = number_value(&app_key, "SystemComponent") != 0;
            let parent = string_value(&app_key, "ParentKeyName");
            let release = string_value(&app_key, "ReleaseType");
            let update = !parent.is_empty()
                || release.to_lowercase().contains("update")
                || release.to_lowercase().contains("hotfix")
                || name.starts_with("KB") && name[2..].chars().all(|c| c.is_ascii_digit());
            if system {
                continue;
            }
            let publisher = string_value(&app_key, "Publisher");
            let version = string_value(&app_key, "DisplayVersion");
            let install_date = format_date(&string_value(&app_key, "InstallDate"));
            let mut size_kb = number_value(&app_key, "EstimatedSize") as u64;
            if size_kb == 0 {
                size_kb = string_value(&app_key, "EstimatedSize")
                    .parse::<u64>()
                    .unwrap_or(0);
            }
            let location = clean_path(&string_value(&app_key, "InstallLocation"));
            let uninstall = string_value(&app_key, "UninstallString");
            let quiet = string_value(&app_key, "QuietUninstallString");
            let full_key = format!(r"{hive_name}\{UNINSTALL}\{sub}");
            apps.push(InstalledApp {
                id: format!("{hive_name}|{sub}"),
                name,
                publisher,
                version,
                install_date,
                size_kb,
                location,
                uninstall,
                quiet_uninstall: quiet,
                hive: hive_name.into(),
                key: full_key,
                source: format!("Реестр, {source}"),
                is_msix: false,
                system_component: system,
                update,
            });
        }
    }
    apps.extend(msix_apps());
    dedupe(&mut apps);
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

fn dedupe(apps: &mut Vec<InstalledApp>) {
    let mut seen = HashSet::new();
    apps.retain(|app| {
        let key = format!(
            "{}|{}",
            util::normalize_name(&app.name),
            util::normalize_name(&app.publisher)
        );
        seen.insert(key)
    });
}

fn string_value(key: &RegKey, name: &str) -> String {
    key.get_value::<String, _>(name).unwrap_or_default()
}

fn number_value(key: &RegKey, name: &str) -> u32 {
    key.get_value::<u32, _>(name).unwrap_or(0)
}

fn clean_path(value: &str) -> String {
    value
        .trim()
        .trim_matches('"')
        .trim_end_matches('\\')
        .to_string()
}

fn format_date(value: &str) -> String {
    let v = value.trim();
    if v.len() == 8 && v.chars().all(|c| c.is_ascii_digit()) {
        format!("{}.{}.{}", &v[6..8], &v[4..6], &v[0..4])
    } else {
        v.to_string()
    }
}

pub fn msix_apps() -> Vec<InstalledApp> {
    let script = "Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable } | Select-Object Name,PackageFullName,PackageFamilyName,PublisherDisplayName,@{n='Version';e={$_.Version.ToString()}},InstallLocation | ConvertTo-Json -Depth 4 -Compress";
    let Ok(value) = util::powershell_json(script, std::time::Duration::from_secs(60)) else {
        return Vec::new();
    };
    let items = match value {
        serde_json::Value::Array(v) => v,
        serde_json::Value::Object(_) => vec![value],
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| {
            let name = item.get("Name")?.as_str()?.to_string();
            let full = item.get("PackageFullName")?.as_str()?.to_string();
            let publisher = item
                .get("PublisherDisplayName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let version = item
                .get("Version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let location = item
                .get("InstallLocation")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(InstalledApp {
                id: format!("msix|{full}"),
                name: friendly_msix_name(&name),
                publisher,
                version,
                install_date: String::new(),
                size_kb: 0,
                location,
                uninstall: format!("msix:{full}"),
                quiet_uninstall: String::new(),
                hive: "MSIX".into(),
                key: full,
                source: "MSIX / Microsoft Store".into(),
                is_msix: true,
                system_component: false,
                update: false,
            })
        })
        .collect()
}

fn friendly_msix_name(name: &str) -> String {
    let short = name.rsplit('.').next().unwrap_or(name);
    match short {
        "WindowsCalculator" => "Калькулятор".into(),
        "WindowsCamera" => "Камера".into(),
        "WindowsPhotos" => "Фотографии".into(),
        "WindowsStore" => "Microsoft Store".into(),
        "WindowsNotepad" => "Блокнот".into(),
        "Paint" => "Paint".into(),
        "ZuneMusic" => "Media Player".into(),
        "ZuneVideo" => "Фильмы и ТВ".into(),
        "WindowsMaps" => "Карты".into(),
        "WindowsWeather" => "Погода".into(),
        "WindowsFeedbackHub" => "Центр отзывов".into(),
        "GetHelp" => "Получить помощь".into(),
        "MicrosoftTeams" => "Microsoft Teams".into(),
        "XboxGamingOverlay" => "Xbox Game Bar".into(),
        _ => name.to_string(),
    }
}

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Чтение списка программ", "Реестр и MSIX", 0, 2);
    let apps = installed_apps();
    ctx.outcome.scanned_programs = apps.len() as u64;
    ctx.progress("Проверка записей программ", "Поиск остатков", 1, 2);
    let mut leftovers = 0;
    for app in &apps {
        if ctx.cancelled() {
            return Ok(());
        }
        if app.update {
            continue;
        }
        if !app.location.is_empty() {
            let path = std::path::Path::new(&app.location);
            if !path.exists() {
                let mut finding = Finding::new(
                    Module::Uninstall,
                    format!("Остаток записи: {}", app.name),
                    app.key.clone(),
                )
                .with(
                    "Остатки программ",
                    Severity::Low,
                    format!(
                        "Запись установленной программы осталась, но папка «{}» не существует.",
                        app.location
                    ),
                    "Реестр Windows",
                    "Удалить запись с резервной копией",
                    ActionKind::DeleteRegistryKey,
                    false,
                )
                .detail("Издатель", app.publisher.clone())
                .detail("Версия", app.version.clone())
                .detail("Путь установки", app.location.clone())
                .detail("Команда удаления", app.uninstall.clone());
                finding.payload = serde_json::json!({
                    "kind": "registry_key",
                    "key": app.key,
                    "label": app.name,
                });
                ctx.emit(finding);
                leftovers += 1;
            }
        }
        if app.uninstall.is_empty() && !app.is_msix {
            let finding = Finding::new(
                Module::Uninstall,
                format!("Нет деинсталлятора: {}", app.name),
                app.key.clone(),
            )
            .with(
                "Удаление программ",
                Severity::Info,
                "В записи нет команды удаления. Штатное удаление может быть недоступно.",
                "Реестр Windows",
                "Проверьте программу вручную",
                ActionKind::None,
                false,
            )
            .detail("Издатель", app.publisher.clone());
            ctx.emit(finding);
        }
    }
    ctx.progress("Чтение списка программ", "Готово", 2, 2);
    ctx.log(format!(
        "Программ: {}, остатков записей: {leftovers}",
        apps.len()
    ));
    Ok(())
}

pub fn leftovers_for(app: &InstalledApp) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut names = vec![app.name.clone()];
    if let Some(short) = app.name.split(' ').next() {
        if short.len() >= 4 {
            names.push(short.to_string());
        }
    }
    for name in &names {
        let normalized = util::normalize_name(name);
        if normalized.len() < 4 {
            continue;
        }
        for base in [
            crate::paths::local_appdata(),
            crate::paths::roaming_appdata(),
            crate::paths::program_data(),
            std::path::PathBuf::from(r"C:\Program Files"),
            std::path::PathBuf::from(r"C:\Program Files (x86)"),
        ] {
            let Ok(entries) = std::fs::read_dir(&base) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if util::normalize_name(fname) == normalized {
                    if app.location.is_empty()
                        || !paths::same_or_inside(&path, std::path::Path::new(&app.location))
                    {
                        let mut finding = Finding::new(
                            Module::Uninstall,
                            format!("Возможный остаток: {fname}"),
                            path.to_string_lossy(),
                        )
                        .with(
                            "Остатки программ",
                            Severity::Low,
                            format!("Папка совпадает с названием удалённой программы «{}».", app.name),
                            "Эвристика по названию",
                            "Проверить и удалить вручную или в карантин",
                            ActionKind::QuarantineFile,
                            false,
                        )
                        .detail("Программа", app.name.clone());
                        finding.size = util::dir_size(&path, &std::sync::atomic::AtomicBool::new(false)).0;
                        finding.payload = serde_json::json!({
                            "kind": "quarantine_path",
                            "path": path.to_string_lossy(),
                        });
                        findings.push(finding);
                    }
                }
            }
        }
    }
    findings
}
