use super::Ctx;
use crate::{
    model::{ActionKind, Finding, Module, Severity},
    paths, store, util,
};
use std::collections::HashSet;
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
};

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Проверка реестра", "Расширения оболочки", 0, 4);
    let mut seen = HashSet::new();
    scan_shell_extensions(ctx, &mut seen);
    ctx.progress("Проверка реестра", "Поиск в Интернете", 1, 4);
    scan_search_scopes(ctx);
    ctx.progress("Проверка реестра", "Ассоциации файлов", 2, 4);
    scan_associations(ctx);
    ctx.progress("Проверка реестра", "Известные записи", 3, 4);
    scan_known_pup_keys(ctx);
    ctx.progress("Проверка реестра", "Готово", 4, 4);
    Ok(())
}

fn scan_shell_extensions(ctx: &mut Ctx, seen: &mut HashSet<String>) {
    let roots = [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "HKLM"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "HKLM"),
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY, "HKCU"),
    ];
    let bases = [
        r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
        r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers",
        r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers",
        r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers",
        r"SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers",
        r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
    ];
    for (hive, view, hive_name) in roots {
        for base in bases {
            let root = RegKey::predef(hive);
            let Ok(key) = root.open_subkey_with_flags(base, KEY_READ | view) else {
                continue;
            };
            for sub in key.enum_keys().flatten() {
                if ctx.cancelled() {
                    return;
                }
                let Ok(handler) = key.open_subkey_with_flags(&sub, KEY_READ | view) else {
                    continue;
                };
                let clsid: String = handler.get_value("").unwrap_or_default();
                let clsid = if clsid.is_empty() { sub.clone() } else { clsid };
                if !clsid.starts_with('{') {
                    continue;
                }
                let dll = resolve_clsid(&clsid, view);
                if dll.is_empty() {
                    continue;
                }
                let full_key = format!(r"{hive_name}\{base}\{sub}");
                if !seen.insert(full_key.clone()) {
                    continue;
                }
                if std::path::Path::new(&dll).exists() {
                    continue;
                }
                let mut finding = Finding::new(
                    Module::Registry,
                    format!("Расширение оболочки без файла: {sub}"),
                    full_key.clone(),
                )
                .with(
                    "Реестр",
                    Severity::Low,
                    format!("Запись ссылается на отсутствующий файл «{dll}»."),
                    "Реестр Windows · расширения оболочки",
                    "Удалить запись с резервной копией",
                    ActionKind::DeleteRegistryKey,
                    false,
                )
                .detail("CLSID", clsid)
                .detail("Файл", dll);
                finding.payload = serde_json::json!({
                    "kind": "registry_key",
                    "key": full_key,
                });
                ctx.emit(finding);
            }
        }
    }
}

fn resolve_clsid(clsid: &str, view: u32) -> String {
    let paths = [
        format!(r"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32"),
        format!(r"SOFTWARE\Classes\CLSID\{clsid}\LocalServer32"),
        format!(r"SOFTWARE\Wow6432Node\Classes\CLSID\{clsid}\InprocServer32"),
    ];
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(hive);
        for path in &paths {
            if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | view) {
                if let Ok(value) = key.get_value::<String, _>("") {
                    return expand_dll(&value);
                }
            }
        }
    }
    String::new()
}

fn expand_dll(value: &str) -> String {
    let value = value.trim().trim_matches('"');
    let value = value.split(',').next().unwrap_or(value).trim();
    if value.contains('%') {
        return paths::expand(value).to_string_lossy().into_owned();
    }
    value.to_string()
}

fn scan_search_scopes(ctx: &mut Ctx) {
    let roots = [
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY, "HKCU"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "HKLM"),
    ];
    for (hive, view, hive_name) in roots {
        let root = RegKey::predef(hive);
        let base = r"SOFTWARE\Microsoft\Internet Explorer\SearchScopes";
        let Ok(key) = root.open_subkey_with_flags(base, KEY_READ | view) else {
            continue;
        };
        for sub in key.enum_keys().flatten() {
            if ctx.cancelled() {
                return;
            }
            let Ok(scope) = key.open_subkey_with_flags(&sub, KEY_READ | view) else {
                continue;
            };
            let url: String = scope.get_value("URL").unwrap_or_default();
            if url.is_empty() {
                continue;
            }
            let lower = url.to_lowercase();
            let bad = [
                "ask.com",
                "conduit",
                "trovi",
                "vosteran",
                "istartsurf",
                "snap.do",
                "mysearch",
                "searchawesome",
                "mindspark",
                "delta-search",
                "babylon",
                "hao123",
                "2345",
            ];
            if !bad.iter().any(|b| lower.contains(b)) {
                continue;
            }
            let full_key = format!(r"{hive_name}\{base}\{sub}");
            let mut finding = Finding::new(
                Module::Registry,
                "Подозрительная поисковая система в реестре",
                full_key.clone(),
            )
            .with(
                "Реестр",
                Severity::High,
                "Поисковая система Internet Explorer указывает на известный угонщик поиска.",
                "Реестр Windows · SearchScopes",
                "Удалить запись с резервной копией",
                ActionKind::DeleteRegistryKey,
                false,
            )
            .detail("URL", url)
            .detail("Идентификатор", sub);
            finding.payload = serde_json::json!({"kind":"registry_key","key":full_key});
            ctx.emit(finding);
        }
    }
}

fn scan_associations(ctx: &mut Ctx) {
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts";
    let Ok(key) = root.open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    let mut count = 0;
    for sub in key.enum_keys().flatten() {
        if ctx.cancelled() || count > 500 {
            return;
        }
        count += 1;
        let Ok(ext) = key.open_subkey_with_flags(format!(r"{sub}\UserChoice"), KEY_READ) else {
            continue;
        };
        let Ok(prog_id) = ext.get_value::<String, _>("ProgId") else {
            continue;
        };
        if prog_id.is_empty() || prog_id.starts_with("AppX") || prog_id.starts_with("Applications\\") {
            continue;
        }
        let Ok(classes) = root.open_subkey_with_flags(r"SOFTWARE\Classes", KEY_READ) else {
            continue;
        };
        let Ok(command_key) = classes.open_subkey_with_flags(
            format!(r"{prog_id}\shell\open\command"),
            KEY_READ,
        ) else {
            continue;
        };
        let Ok(command) = command_key.get_value::<String, _>("") else {
            continue;
        };
        let exe = crate::scan::autostart::extract_exe(&command);
        if exe.is_empty() || std::path::Path::new(&exe).exists() {
            continue;
        }
        let full_key = format!(r"HKCU\SOFTWARE\Classes\{prog_id}\shell\open\command");
        let mut finding = Finding::new(
            Module::Registry,
            format!("Ассоциация файлов указывает на отсутствующий файл: {sub}"),
            full_key.clone(),
        )
        .with(
            "Реестр",
            Severity::Low,
            format!("Программа «{prog_id}» не найдена, но осталась ассоциация."),
            "Реестр Windows · FileExts",
            "Проверьте ассоциацию вручную",
            ActionKind::None,
            false,
        )
        .detail("Расширение", sub)
        .detail("ProgId", prog_id)
        .detail("Команда", command);
        finding.payload = serde_json::json!({"kind":"registry_key","key":full_key});
        ctx.emit(finding);
    }
}

fn scan_known_pup_keys(ctx: &mut Ctx) {
    let Ok(entries) = store::pup_entries(ctx.db) else {
        return;
    };
    let broad = [
        "tencent",
        "iobit",
        "mail.ru",
        "mailru",
        "yandex",
        "vk",
        "opera",
        "google",
        "microsoft",
        "baidu",
        "kingsoft",
        "amigo",
    ];
    let mut seen = HashSet::new();
    for entry in &entries {
        if !entry.confirmed() || entry.confidence < 80 {
            continue;
        }
        for fragment in &entry.registry {
            if fragment.len() < 4 {
                continue;
            }
            let lower = fragment.to_lowercase();
            if broad.iter().any(|b| lower == *b) {
                continue;
            }
            for (hive, hive_name) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
                let root = RegKey::predef(hive);
                for sub in [format!(r"SOFTWARE\{fragment}"), format!(r"SOFTWARE\Wow6432Node\{fragment}")] {
                    if !key_exists(&root, &sub) {
                        continue;
                    }
                    let full_key = format!(r"{hive_name}\{sub}");
                    if !seen.insert(full_key.clone()) {
                        continue;
                    }
                    let mut finding = Finding::new(
                        Module::Registry,
                        format!("Запись известного ПО: {}", entry.name),
                        full_key.clone(),
                    )
                    .with(
                        "Реестр",
                        Severity::Low,
                        format!(
                            "Ветка совпадает с записью базы «{}». Удаляйте только после проверки связанных программ.",
                            entry.name
                        ),
                        format!("База ThodCleaner · {}", entry.id),
                        "Проверить и удалить с резервной копией",
                        ActionKind::DeleteRegistryKey,
                        false,
                    )
                    .detail("Запись базы", entry.name.clone())
                    .detail("Уверенность", format!("{}%", entry.confidence));
                    finding.payload = serde_json::json!({
                        "kind": "registry_key",
                        "key": full_key,
                        "label": entry.name,
                    });
                    ctx.emit(finding);
                }
            }
        }
    }
}

fn key_exists(root: &RegKey, path: &str) -> bool {
    root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
}
