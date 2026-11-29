use super::Ctx;
use crate::{
    model::{ActionKind, Finding, Module, Severity},
    paths, util,
};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
};

#[derive(Clone, Debug, Default)]
pub struct AutoEntry {
    pub kind: String,
    pub name: String,
    pub command: String,
    pub path: String,
    pub publisher: String,
    pub signature: String,
    pub enabled: bool,
    pub location: String,
    pub risk: Severity,
    pub reason: String,
    pub action: ActionKind,
    pub payload: Value,
    pub flagged: bool,
    pub system: bool,
}

impl Default for Severity {
    fn default() -> Self {
        Severity::Info
    }
}

pub fn collect() -> Vec<AutoEntry> {
    let mut entries = Vec::new();
    collect_run(&mut entries);
    collect_startup(&mut entries);
    collect_services(&mut entries);
    collect_tasks(&mut entries);
    collect_winlogon(&mut entries);
    collect_ifeo(&mut entries);
    collect_appinit(&mut entries);
    collect_wmi(&mut entries);
    enrich(&mut entries);
    entries
}

fn enrich(entries: &mut [AutoEntry]) {
    let paths: Vec<PathBuf> = entries
        .iter()
        .map(|e| PathBuf::from(&e.path))
        .filter(|p| p.is_file())
        .collect();
    let sigs = util::signatures(&paths);
    for entry in entries.iter_mut() {
        if entry.path.is_empty() {
            continue;
        }
        if let Some(info) = sigs.get(&entry.path.to_lowercase()) {
            entry.signature = info.status.clone();
            entry.publisher = publisher_from_subject(&info.subject);
        }
        let signed = entry.signature.eq_ignore_ascii_case("Valid");
        let microsoft = entry.publisher.to_lowercase().contains("microsoft");
        let user_path = util::is_user_writable(Path::new(&entry.path));
        let windows_path = entry
            .path
            .to_lowercase()
            .contains("\\windows\\system32\\")
            || entry
                .path
                .to_lowercase()
                .contains("\\windows\\syswow64\\");
        entry.system = windows_path && (microsoft || entry.publisher.is_empty());
        let command = entry.command.to_lowercase();
        let script = command.contains("powershell")
            || command.contains("wscript")
            || command.contains("cscript")
            || command.contains("mshta")
            || command.contains("rundll32")
            || command.contains("-encodedcommand")
            || command.contains("cmd.exe /c");
        if !entry.enabled {
            entry.risk = Severity::Info;
            entry.reason = "Элемент отключён.".into();
            entry.flagged = false;
            continue;
        }
        if entry.system && !script {
            entry.risk = Severity::Info;
            entry.reason = "Системный компонент Windows.".into();
            entry.flagged = false;
            continue;
        }
        if entry.kind == "Служба" && user_path {
            entry.risk = Severity::High;
            entry.reason = "Служба запускается из пользовательской папки.".into();
            entry.flagged = true;
        } else if script && (user_path || entry.kind != "Служба") {
            entry.risk = Severity::High;
            entry.reason = "Автозапуск через скрипт или интерпретатор командной строки.".into();
            entry.flagged = true;
        } else if user_path && !signed {
            entry.risk = Severity::Medium;
            entry.reason = "Неподписанный файл в пользовательской папке.".into();
            entry.flagged = true;
        } else if !signed && !microsoft && entry.kind == "Автозапуск" {
            entry.risk = Severity::Low;
            entry.reason = "Автозапуск без действительной цифровой подписи.".into();
            entry.flagged = true;
        } else {
            entry.risk = Severity::Info;
            entry.reason = if signed {
                "Подпись действительна.".into()
            } else {
                "Обычный элемент автозагрузки.".into()
            };
            entry.flagged = false;
        }
        if entry.kind == "Автозапуск" && entry.location == "Winlogon" {
            entry.risk = Severity::High;
            entry.reason = "Изменён параметр входа в Windows (Winlogon).".into();
            entry.flagged = true;
        }
        if entry.kind == "Автозапуск" && entry.location == "IFEO" {
            entry.risk = Severity::High;
            entry.reason = "Отладчик Image File Execution Options перехватывает запуск программы.".into();
            entry.flagged = true;
        }
        if entry.kind == "Автозапуск" && entry.location == "AppInit" {
            entry.risk = Severity::High;
            entry.reason = "AppInit_DLLs загружает стороннюю библиотеку во все процессы.".into();
            entry.flagged = true;
        }
    }
}

fn publisher_from_subject(subject: &str) -> String {
    subject
        .split(',')
        .find_map(|part| part.trim().strip_prefix("CN=").map(str::to_string))
        .unwrap_or_default()
}

fn push(entries: &mut Vec<AutoEntry>, entry: AutoEntry) {
    entries.push(entry);
}

fn collect_run(entries: &mut Vec<AutoEntry>) {
    let keys = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "HKCU",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM",
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM",
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "HKCU",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "HKLM",
            KEY_WOW64_64KEY,
        ),
    ];
    let mut seen = HashSet::new();
    for (hive, subkey, hive_name, view) in keys {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ | view) else {
            continue;
        };
        for (name, _) in key.enum_values().flatten() {
            let Ok(command) = key.get_value::<String, _>(&name) else {
                continue;
            };
            if command.trim().is_empty() {
                continue;
            }
            let path = extract_exe(&command);
            let unique = format!("{hive_name}|{subkey}|{name}");
            if !seen.insert(unique) {
                continue;
            }
            push(
                entries,
                AutoEntry {
                    kind: "Автозапуск".into(),
                    name: name.clone(),
                    command: command.clone(),
                    path,
                    enabled: true,
                    location: if subkey.contains("Policies") {
                        "Политика".into()
                    } else {
                        "Run".into()
                    },
                    action: ActionKind::DisableAutostart,
                    payload: serde_json::json!({
                        "kind": "autostart",
                        "hive": hive_name,
                        "key": subkey,
                        "name": name,
                        "value": command,
                    }),
                    ..Default::default()
                },
            );
        }
    }
}

fn collect_startup(entries: &mut Vec<AutoEntry>) {
    let folders = [
        paths::roaming_appdata()
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup"),
        paths::program_data()
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup"),
    ];
    for folder in folders {
        let Ok(items) = std::fs::read_dir(&folder) else {
            continue;
        };
        for item in items.flatten() {
            let path = item.path();
            if path.is_dir() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Автозапуск")
                .to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let command = path.to_string_lossy().into_owned();
            push(
                entries,
                AutoEntry {
                    kind: "Автозапуск".into(),
                    name,
                    command: command.clone(),
                    path: command.clone(),
                    enabled: true,
                    location: "Папка «Автозагрузка»".into(),
                    action: ActionKind::DisableAutostart,
                    payload: serde_json::json!({
                        "kind": "startup_file",
                        "path": command,
                    }),
                    ..Default::default()
                },
            );
        }
    }
}

fn collect_services(entries: &mut Vec<AutoEntry>) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = root.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services",
        KEY_READ | KEY_WOW64_64KEY,
    ) else {
        return;
    };
    for name in key.enum_keys().flatten() {
        let Ok(service) = key.open_subkey_with_flags(&name, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let ty: u32 = service.get_value("Type").unwrap_or(0);
        if ty & 0x30 == 0 || ty & 0x3 != 0 {
            continue; // только службы, не драйверы
        }
        let start: u32 = service.get_value("Start").unwrap_or(4);
        let display: String = service
            .get_value("DisplayName")
            .unwrap_or_else(|_| name.clone());
        let image: String = service.get_value("ImagePath").unwrap_or_default();
        let path = extract_exe(&image);
        push(
            entries,
            AutoEntry {
                kind: "Служба".into(),
                name: display,
                command: image,
                path,
                enabled: start != 4,
                location: format!("Служба · {name}"),
                action: ActionKind::DisableService,
                payload: serde_json::json!({
                    "kind": "service",
                    "name": name,
                    "start": start,
                }),
                ..Default::default()
            },
        );
    }
}

fn collect_tasks(entries: &mut Vec<AutoEntry>) {
    let script = "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | ForEach-Object { $a=$_.Actions | Select-Object -First 1; [pscustomobject]@{Name=$_.TaskName;Path=$_.TaskPath;State=$_.State.ToString();Exe=$a.Execute;Args=$a.Arguments;Author=$_.Author} } | ConvertTo-Json -Depth 4 -Compress";
    let Ok(value) = util::powershell_json(script, std::time::Duration::from_secs(60)) else {
        return;
    };
    let items = match value {
        Value::Array(v) => v,
        Value::Object(_) => vec![value],
        _ => return,
    };
    for item in items {
        let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let task_path = item.get("Path").and_then(|v| v.as_str()).unwrap_or("\\");
        let state = item.get("State").and_then(|v| v.as_str()).unwrap_or("Ready");
        let exe = item.get("Exe").and_then(|v| v.as_str()).unwrap_or("");
        let args = item.get("Args").and_then(|v| v.as_str()).unwrap_or("");
        let command = if args.is_empty() {
            exe.to_string()
        } else {
            format!("{exe} {args}")
        };
        let path = if exe.is_empty() {
            String::new()
        } else {
            extract_exe(exe)
        };
        push(
            entries,
            AutoEntry {
                kind: "Задание".into(),
                name: name.to_string(),
                command,
                path,
                enabled: !state.eq_ignore_ascii_case("Disabled"),
                location: format!("Планировщик · {task_path}"),
                action: ActionKind::DisableTask,
                payload: serde_json::json!({
                    "kind": "task",
                    "name": name,
                    "path": task_path,
                }),
                ..Default::default()
            },
        );
    }
}

fn collect_winlogon(entries: &mut Vec<AutoEntry>) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let Ok(key) = root.open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    let shell: String = key.get_value("Shell").unwrap_or_else(|_| "explorer.exe".into());
    if shell.to_lowercase() != "explorer.exe" {
        push(
            entries,
            AutoEntry {
                kind: "Автозапуск".into(),
                name: "Winlogon Shell".into(),
                command: shell.clone(),
                path: extract_exe(&shell),
                enabled: true,
                location: "Winlogon".into(),
                action: ActionKind::None,
                payload: serde_json::json!({
                    "kind": "registry_value",
                    "key": format!(r"HKLM\{key_path}"),
                    "name": "Shell",
                }),
                ..Default::default()
            },
        );
    }
    let userinit: String = key
        .get_value("Userinit")
        .unwrap_or_else(|_| r"C:\Windows\system32\userinit.exe,".into());
    let normalized = userinit.to_lowercase().replace(' ', "");
    if !normalized.starts_with(r"c:\windows\system32\userinit.exe") {
        push(
            entries,
            AutoEntry {
                kind: "Автозапуск".into(),
                name: "Winlogon Userinit".into(),
                command: userinit.clone(),
                path: extract_exe(&userinit),
                enabled: true,
                location: "Winlogon".into(),
                action: ActionKind::None,
                payload: serde_json::json!({
                    "kind": "registry_value",
                    "key": format!(r"HKLM\{key_path}"),
                    "name": "Userinit",
                }),
                ..Default::default()
            },
        );
    }
}

fn collect_ifeo(entries: &mut Vec<AutoEntry>) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Ok(key) = root.open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    for sub in key.enum_keys().flatten() {
        let Ok(item) = key.open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let debugger: String = item.get_value("Debugger").unwrap_or_default();
        if debugger.trim().is_empty() {
            continue;
        }
        push(
            entries,
            AutoEntry {
                kind: "Автозапуск".into(),
                name: format!("IFEO: {sub}"),
                command: debugger.clone(),
                path: extract_exe(&debugger),
                enabled: true,
                location: "IFEO".into(),
                action: ActionKind::DeleteRegistryKey,
                payload: serde_json::json!({
                    "kind": "registry_key",
                    "key": format!(r"HKLM\{base}\{sub}"),
                }),
                ..Default::default()
            },
        );
    }
}

fn collect_appinit(entries: &mut Vec<AutoEntry>) {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    let Ok(key) = root.open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    let dlls: String = key.get_value("AppInit_DLLs").unwrap_or_default();
    if dlls.trim().is_empty() {
        return;
    }
    push(
        entries,
        AutoEntry {
            kind: "Автозапуск".into(),
            name: "AppInit_DLLs".into(),
            command: dlls.clone(),
            path: extract_exe(&dlls),
            enabled: true,
            location: "AppInit".into(),
            action: ActionKind::DeleteRegistryValue,
            payload: serde_json::json!({
                "kind": "registry_value",
                "key": format!(r"HKLM\{key_path}"),
                "name": "AppInit_DLLs",
            }),
            ..Default::default()
        },
    );
}

fn collect_wmi(entries: &mut Vec<AutoEntry>) {
    let script = "Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select-Object Name,Query | ConvertTo-Json -Depth 3 -Compress";
    let Ok(value) = util::powershell_json(script, std::time::Duration::from_secs(25)) else {
        return;
    };
    let items = match value {
        Value::Array(v) => v,
        Value::Object(_) => vec![value],
        _ => return,
    };
    for item in items {
        let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("WMI");
        let query = item.get("Query").and_then(|v| v.as_str()).unwrap_or("");
        push(
            entries,
            AutoEntry {
                kind: "Автозапуск".into(),
                name: format!("WMI: {name}"),
                command: query.to_string(),
                path: String::new(),
                enabled: true,
                location: "WMI".into(),
                action: ActionKind::None,
                payload: serde_json::json!({ "kind": "wmi", "name": name }),
                ..Default::default()
            },
        );
    }
}

pub fn extract_exe(command: &str) -> String {
    let command = command.trim();
    if command.is_empty() {
        return String::new();
    }
    if let Some((exe, _, _)) = util::parse_uninstall_command(command) {
        return exe;
    }
    String::new()
}

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Проверка автозагрузки", "Чтение записей", 0, 3);
    let entries = collect();
    ctx.outcome.scanned_objects += entries.len() as u64;
    ctx.progress("Проверка автозагрузки", "Оценка риска", 1, 3);
    for entry in &entries {
        if ctx.cancelled() {
            return Ok(());
        }
        if !entry.flagged {
            continue;
        }
        let title = format!("{}: {}", entry.kind, entry.name);
        let mut finding = Finding::new(
            Module::Autostart,
            title,
            if entry.path.is_empty() {
                entry.command.clone()
            } else {
                entry.path.clone()
            },
        )
        .with(
            "Автозагрузка",
            entry.risk,
            entry.reason.clone(),
            if entry.signature.is_empty() {
                "Эвристика ThodCleaner"
            } else {
                "Проверка подписи и пути"
            },
            if entry.action == ActionKind::None {
                "Проверьте элемент вручную"
            } else {
                "Отключить (с резервной копией)"
            },
            entry.action,
            false,
        )
        .detail("Тип", entry.kind.clone())
        .detail("Расположение", entry.location.clone())
        .detail("Команда", entry.command.clone())
        .detail("Подпись", if entry.signature.is_empty() { "нет данных".into() } else { entry.signature.clone() })
        .detail("Издатель", if entry.publisher.is_empty() { "неизвестен".into() } else { entry.publisher.clone() });
        if !entry.enabled {
            finding = finding.detail("Состояние", "Отключено");
        }
        finding.payload = entry.payload.clone();
        ctx.emit(finding);
    }
    ctx.progress("Проверка автозагрузки", "Готово", 3, 3);
    Ok(())
}
