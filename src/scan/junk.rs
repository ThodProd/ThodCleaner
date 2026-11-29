use super::Ctx;
use crate::{
    model::{ActionKind, Finding, Module, Severity},
    paths, util,
};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Contents,
    FilesOlder,
    Recycle,
}

struct Target {
    label: &'static str,
    category: &'static str,
    paths: Vec<PathBuf>,
    mode: Mode,
    admin: bool,
    min_age_hours: u64,
    safe: bool,
    severity: Severity,
    recommendation: &'static str,
}

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    let mut targets = build_targets();
    // Убираем вложенные и повторяющиеся пути.
    targets.retain(|t| !t.paths.is_empty());
    let total = targets.len() as u64;
    ctx.progress("Поиск временных файлов", "", 0, total);

    for (index, target) in targets.iter().enumerate() {
        if ctx.cancelled() {
            return Ok(());
        }
        ctx.progress(
            "Поиск временных файлов",
            target.label,
            index as u64,
            total,
        );
        let (size, files) = match target.mode {
            Mode::Recycle => (recycle_size(ctx), 0),
            Mode::FilesOlder => {
                let mut size = 0;
                let mut files = 0;
                for path in &target.paths {
                    let (s, f) = dir_size_older(path, target.min_age_hours, ctx);
                    size += s;
                    files += f;
                }
                (size, files)
            }
            Mode::Contents => {
                let mut size = 0;
                let mut files = 0;
                for path in &target.paths {
                    let (s, f) = util::dir_size(path, ctx.cancel);
                    size += s;
                    files += f;
                }
                (size, files)
            }
        };
        if size == 0 {
            continue;
        }
        if target.mode == Mode::Recycle && size < 1024 {
            continue;
        }
        let object = target
            .paths
            .first()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| target.label.to_string());
        let mut finding = Finding::new(Module::Junk, target.label, object)
            .with(
                target.category,
                target.severity,
                if target.mode == Mode::Recycle {
                    "В корзине есть удалённые файлы, которые занимают место.".to_string()
                } else if target.mode == Mode::FilesOlder {
                    format!(
                        "Файлы старше {} ч занимают место и не используются.",
                        target.min_age_hours
                    )
                } else {
                    "Временные файлы и кэши можно безопасно удалить.".to_string()
                },
                "Файловая система Windows",
                target.recommendation,
                if target.mode == Mode::Recycle {
                    ActionKind::EmptyRecycleBin
                } else {
                    ActionKind::DeleteDir
                },
                target.safe,
            )
            .detail("Файлов", util::format_count(files))
            .detail("Размер", util::format_bytes(size))
            .detail(
                "Права",
                if target.admin {
                    "Нужны права администратора"
                } else {
                    "Достаточно прав пользователя"
                },
            );
        for path in target.paths.iter().take(8) {
            finding = finding.detail("Путь", path.to_string_lossy().into_owned());
        }
        finding.size = size;
        finding.payload = serde_json::json!({
            "kind": "junk",
            "mode": match target.mode {
                Mode::Contents => "contents",
                Mode::FilesOlder => "older",
                Mode::Recycle => "recycle",
            },
            "paths": target.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "minAgeHours": target.min_age_hours,
            "label": target.label,
        });
        ctx.emit(finding);
    }
    ctx.progress("Поиск временных файлов", "Готово", total, total);
    Ok(())
}

fn build_targets() -> Vec<Target> {
    let local = paths::local_appdata();
    let roaming = paths::roaming_appdata();
    let win = paths::windows_dir();
    let mut targets = Vec::new();

    let mut user_temp = vec![
        local.join("Temp"),
        paths::expand("%TEMP%"),
        paths::expand("%TMP%"),
    ];
    dedupe(&mut user_temp);
    targets.push(Target {
        label: "Временные файлы пользователя",
        category: "Временные файлы",
        paths: user_temp,
        mode: Mode::Contents,
        admin: false,
        min_age_hours: 1,
        safe: true,
        severity: Severity::Low,
        recommendation: "Очистить",
    });

    targets.push(Target {
        label: "Временные файлы Windows",
        category: "Временные файлы",
        paths: vec![win.join("Temp")],
        mode: Mode::Contents,
        admin: true,
        min_age_hours: 1,
        safe: true,
        severity: Severity::Low,
        recommendation: "Очистить",
    });

    targets.push(Target {
        label: "Кэш обновлений Windows",
        category: "Обновления Windows",
        paths: vec![win.join("SoftwareDistribution").join("Download")],
        mode: Mode::Contents,
        admin: true,
        min_age_hours: 2,
        safe: true,
        severity: Severity::Low,
        recommendation: "Очистить загруженные обновления",
    });

    let do_cache = win
        .join("ServiceProfiles")
        .join("NetworkService")
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("Windows")
        .join("DeliveryOptimization")
        .join("Cache");
    if do_cache.exists() {
        targets.push(Target {
            label: "Кэш оптимизации доставки",
            category: "Обновления Windows",
            paths: vec![do_cache],
            mode: Mode::Contents,
            admin: true,
            min_age_hours: 2,
            safe: true,
            severity: Severity::Info,
            recommendation: "Очистить кэш",
        });
    }

    targets.push(Target {
        label: "Журналы Windows",
        category: "Журналы",
        paths: vec![win.join("Logs").join("CBS")],
        mode: Mode::FilesOlder,
        admin: true,
        min_age_hours: 168,
        safe: true,
        severity: Severity::Info,
        recommendation: "Удалить старые журналы",
    });

    targets.push(Target {
        label: "Дампы и отчёты о сбоях",
        category: "Дампы",
        paths: vec![
            win.join("Minidump"),
            local.join("CrashDumps"),
            win.join("LiveKernelReports"),
        ],
        mode: Mode::Contents,
        admin: true,
        min_age_hours: 0,
        safe: true,
        severity: Severity::Info,
        recommendation: "Удалить дампы",
    });

    targets.push(Target {
        label: "Prefetch",
        category: "Системный кэш",
        paths: vec![win.join("Prefetch")],
        mode: Mode::FilesOlder,
        admin: true,
        min_age_hours: 168,
        safe: true,
        severity: Severity::Info,
        recommendation: "Удалить устаревшие файлы Prefetch",
    });

    targets.push(Target {
        label: "Кэш Internet Explorer и Windows",
        category: "Кэш",
        paths: vec![
            local.join("Microsoft").join("Windows").join("INetCache"),
            local.join("Microsoft").join("Windows").join("WebCache"),
            local.join("Microsoft").join("Windows").join("Explorer").join("ThumbCacheToDelete"),
        ],
        mode: Mode::Contents,
        admin: false,
        min_age_hours: 0,
        safe: true,
        severity: Severity::Info,
        recommendation: "Очистить кэш",
    });

    let mut browser_targets = browser_caches(&local, &roaming);
    targets.append(&mut browser_targets);

    let old = win.join("..").join("Windows.old");
    if old.exists() {
        targets.push(Target {
            label: "Предыдущая версия Windows",
            category: "Системные файлы",
            paths: vec![old],
            mode: Mode::Contents,
            admin: true,
            min_age_hours: 0,
            safe: false,
            severity: Severity::Info,
            recommendation: "Удаляйте только через «Параметры → Система → Память» или «Очистка диска»",
        });
    }

    targets.push(Target {
        label: "Корзина",
        category: "Корзина",
        paths: Vec::new(),
        mode: Mode::Recycle,
        admin: false,
        min_age_hours: 0,
        safe: false,
        severity: Severity::Info,
        recommendation: "Очистить корзину (файлы будут удалены безвозвратно)",
    });

    targets
}

fn browser_caches(local: &Path, roaming: &Path) -> Vec<Target> {
    let mut targets = Vec::new();
    let chromium = [
        ("Google Chrome", local.join("Google").join("Chrome").join("User Data")),
        ("Microsoft Edge", local.join("Microsoft").join("Edge").join("User Data")),
        (
            "Brave",
            local
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
        ),
        (
            "Opera",
            roaming.join("Opera Software").join("Opera Stable"),
        ),
        (
            "Яндекс.Браузер",
            local
                .join("Yandex")
                .join("YandexBrowser")
                .join("User Data"),
        ),
    ];
    let cache_names = [
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnCache",
        "GrShaderCache",
        "ShaderCache",
        "Service Worker\\CacheStorage",
        "Service Worker\\ScriptCache",
    ];
    for (_name, base) in chromium {
        if !base.exists() {
            continue;
        }
        let mut paths = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let dir = entry.path();
                if !dir.is_dir() {
                    continue;
                }
                let fname = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname == "Default" || fname.starts_with("Profile ") || fname == "Guest Profile" {
                    for cache in cache_names {
                        let path = dir.join(cache);
                        if path.exists() {
                            paths.push(path);
                        }
                    }
                }
            }
        }
        for cache in ["Cache", "Code Cache", "GPUCache"] {
            let path = base.join(cache);
            if path.exists() {
                paths.push(path);
            }
        }
        dedupe(&mut paths);
        if !paths.is_empty() {
            targets.push(Target {
                label: "Кэш браузера",
                category: "Браузеры",
                paths,
                mode: Mode::Contents,
                admin: false,
                min_age_hours: 0,
                safe: true,
                severity: Severity::Info,
                recommendation: "Очистить кэш браузера",
            });
        }
    }

    let firefox_profiles = roaming.join("Mozilla").join("Firefox").join("Profiles");
    let firefox_local = local.join("Mozilla").join("Firefox").join("Profiles");
    let mut paths = Vec::new();
    for base in [firefox_profiles, firefox_local] {
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let dir = entry.path();
                if dir.is_dir() {
                    for cache in ["cache2", "startupCache", "shader-cache", "thumbnails"] {
                        let path = dir.join(cache);
                        if path.exists() {
                            paths.push(path);
                        }
                    }
                }
            }
        }
    }
    dedupe(&mut paths);
    if !paths.is_empty() {
        targets.push(Target {
            label: "Кэш Firefox",
            category: "Браузеры",
            paths,
            mode: Mode::Contents,
            admin: false,
            min_age_hours: 0,
            safe: true,
            severity: Severity::Info,
            recommendation: "Очистить кэш Firefox",
        });
    }
    targets
}

fn dedupe(paths: &mut Vec<PathBuf>) {
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| {
        let key = p.to_string_lossy().to_lowercase();
        !key.is_empty() && seen.insert(key)
    });
}

fn dir_size_older(path: &Path, hours: u64, ctx: &Ctx) -> (u64, u64) {
    let mut size = 0;
    let mut files = 0;
    if !path.exists() {
        return (0, 0);
    }
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if ctx.cancelled() {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let old = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() / 3600 >= hours)
            .unwrap_or(false);
        if old {
            size += entry.metadata().map(|m| m.len()).unwrap_or(0);
            files += 1;
        }
    }
    (size, files)
}

fn recycle_size(ctx: &Ctx) -> u64 {
    let mut total = 0;
    for letter in b'C'..=b'Z' {
        let root = PathBuf::from(format!("{}:\\$Recycle.Bin", letter as char));
        if !root.exists() {
            continue;
        }
        let (size, _) = util::dir_size(&root, ctx.cancel);
        total += size;
    }
    total
}
