use crate::{
    model::{ActionKind, CleanOutcome, Finding, Progress, QuarantineItem, WorkerEvent},
    paths::{self, Paths},
    scan::hosts,
    store, util,
};
use rusqlite::Connection;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
    },
    time::Duration,
};

pub struct Ctx<'a> {
    pub paths: &'a Paths,
    pub db: &'a Connection,
    pub tx: &'a Sender<WorkerEvent>,
    pub cancel: &'a AtomicBool,
    pub outcome: CleanOutcome,
}

impl Ctx<'_> {
    fn log(&self, text: impl Into<String>) {
        let _ = self.tx.send(WorkerEvent::Log(text.into()));
    }
}

pub fn run(
    findings: &[Finding],
    paths: &Paths,
    db: &Connection,
    tx: &Sender<WorkerEvent>,
    cancel: &AtomicBool,
) -> CleanOutcome {
    let mut ctx = Ctx {
        paths,
        db,
        tx,
        cancel,
        outcome: CleanOutcome {
            title: "Исправление".into(),
            ..Default::default()
        },
    };
    let total = findings.len().max(1) as u64;
    for (index, finding) in findings.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            ctx.outcome.notes.push("Операция отменена.".into());
            break;
        }
        let _ = tx.send(WorkerEvent::Progress(Progress {
            module: finding.module,
            label: format!("{} · {}/{}", finding.action.label(), index + 1, findings.len()),
            current: finding.title.clone(),
            done: index as u64,
            total,
            fraction: index as f32 / total as f32,
        }));
        match apply(finding, &mut ctx) {
            Ok(message) => {
                ctx.outcome.fixed += 1;
                ctx.outcome.fixed_ids.push(finding.id.clone());
                ctx.outcome.freed += finding.size;
                let _ = store::add_history(
                    db,
                    "action",
                    &finding.title,
                    &message,
                    true,
                );
                ctx.outcome.notes.push(message);
            }
            Err(error) => {
                ctx.outcome.failed += 1;
                let text = format!("{}: {error}", finding.title);
                let _ = store::add_history(db, "action", &finding.title, &text, false);
                ctx.outcome.errors.push(text);
            }
        }
    }
    let _ = tx.send(WorkerEvent::Progress(Progress {
        module: crate::model::Module::System,
        label: "Готово".into(),
        current: String::new(),
        done: total,
        total,
        fraction: 1.0,
    }));
    ctx.outcome
}

fn payload_str(finding: &Finding, key: &str) -> String {
    finding
        .payload
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn apply(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    match finding.action {
        ActionKind::QuarantineFile => quarantine(finding, ctx),
        ActionKind::DeleteFile => delete_file(finding, ctx),
        ActionKind::DeleteDir => clean_dir(finding, ctx),
        ActionKind::EmptyRecycleBin => {
            util::empty_recycle_bin()?;
            Ok("Корзина очищена".into())
        }
        ActionKind::DisableAutostart => disable_autostart(finding, ctx),
        ActionKind::DeleteAutostart => delete_autostart(finding, ctx),
        ActionKind::DisableService => disable_service(finding, ctx),
        ActionKind::DeleteService => delete_service(finding, ctx),
        ActionKind::DisableTask => task_command(finding, ctx, true),
        ActionKind::DeleteTask => task_command(finding, ctx, false),
        ActionKind::DeleteRegistryKey => delete_registry_key(finding, ctx),
        ActionKind::DeleteRegistryValue | ActionKind::RemoveBrowserPolicy => {
            delete_registry_value(finding, ctx)
        }
        ActionKind::Uninstall => uninstall(finding, ctx),
        ActionKind::RestoreHosts => {
            let message = hosts::restore_latest(ctx.paths)?;
            Ok(message)
        }
        ActionKind::None => Err("Для этого объекта нет автоматического действия".into()),
    }
}

fn timestamp() -> String {
    util::now_local().format("%Y%m%d-%H%M%S").to_string()
}

fn safe_name(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.chars().take(60).collect()
}

fn guard(path: &Path, paths: &Paths) -> Result<(), String> {
    let text = path.to_string_lossy().to_lowercase();
    let trimmed = text.trim_end_matches('\\');
    if trimmed.len() < 4 {
        return Err("Путь слишком короткий".into());
    }
    if trimmed.ends_with(':') {
        return Err("Нельзя изменять корень диска".into());
    }
    let roots = [
        paths.data.to_string_lossy().to_lowercase(),
        paths::windows_dir().to_string_lossy().to_lowercase(),
        paths::program_data().to_string_lossy().to_lowercase(),
        paths::local_appdata().to_string_lossy().to_lowercase(),
        paths::roaming_appdata().to_string_lossy().to_lowercase(),
        paths::user_profile().to_string_lossy().to_lowercase(),
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
    ];
    for root in roots {
        let root = root.trim_end_matches('\\');
        if !root.is_empty() && trimmed == root {
            return Err("Нельзя изменять корневую папку".into());
        }
    }
    for forbidden in [
        "\\windows\\system32",
        "\\windows\\syswow64",
        "\\windows\\winsxs",
        "\\windows\\servicing",
        "\\windows\\system volume information",
        "\\$recycle.bin",
        "\\system volume information",
        "\\windows\\boot",
        "\\windows\\fonts",
    ] {
        if text.contains(forbidden) {
            return Err("Системный компонент защищён от изменения".into());
        }
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let lower = name.to_lowercase();
        if matches!(
            lower.as_str(),
            "desktop.ini" | "ntuser.dat" | "bootmgr" | "pagefile.sys" | "hiberfil.sys" | "swapfile.sys"
        ) {
            return Err("Служебный файл защищён от изменения".into());
        }
    }
    Ok(())
}

fn move_path(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => {
            if from.is_dir() {
                copy_dir(from, to)?;
                std::fs::remove_dir_all(from).map_err(|e| {
                    format!("Скопировано, но не удалось удалить исходную папку: {e}")
                })
            } else {
                std::fs::copy(from, to).map_err(|e| format!("Не удалось скопировать: {e}"))?;
                std::fs::remove_file(from).map_err(|e| {
                    format!("Скопировано, но не удалось удалить исходный файл: {e}")
                })
            }
        }
    }
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(from)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let source = entry.path();
        let target = to.join(entry.file_name());
        if source.is_dir() {
            copy_dir(&source, &target)?;
        } else {
            std::fs::copy(&source, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn quarantine(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let raw = payload_str(finding, "path");
    let raw = if raw.is_empty() {
        finding.object.clone()
    } else {
        raw
    };
    let path = PathBuf::from(&raw);
    if !path.exists() {
        return Err("Объект уже отсутствует".into());
    }
    guard(&path, ctx.paths)?;
    if paths::same_or_inside(&path, &ctx.paths.data) {
        return Err("Нельзя поместить в карантин собственные данные ThodCleaner".into());
    }
    let is_dir = path.is_dir();
    let size = if is_dir {
        util::dir_size(&path, ctx.cancel).0
    } else {
        util::file_size(&path)
    };
    let sha256 = if is_dir {
        String::new()
    } else {
        util::sha256_file(&path, ctx.cancel).unwrap_or_default()
    };
    let id = format!("{}-{}", timestamp(), &uuid::Uuid::new_v4().to_string()[..8]);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("object")
        .to_string();
    let stored = ctx.paths.quarantine.join(format!("{id}_{name}.q"));
    move_path(&path, &stored)?;
    let item = QuarantineItem {
        id: id.clone(),
        original: path.to_string_lossy().into_owned(),
        stored: stored.to_string_lossy().into_owned(),
        sha256: sha256.clone(),
        size,
        kind: if is_dir { "Папка".into() } else { "Файл".into() },
        reason: payload_str(finding, "reason")
            .is_empty()
            .then(|| finding.reason.clone())
            .unwrap_or_else(|| payload_str(finding, "reason")),
        created: util::now_human(),
        restored: false,
    };
    if let Ok(json) = serde_json::to_vec_pretty(&item) {
        let _ = std::fs::write(ctx.paths.quarantine.join(format!("{id}.json")), json);
    }
    store::add_quarantine(ctx.db, &item)?;
    ctx.log(format!("В карантин: {name}"));
    Ok(format!("Перемещено в карантин: {name}"))
}

fn delete_file(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let raw = payload_str(finding, "path");
    let raw = if raw.is_empty() {
        finding.object.clone()
    } else {
        raw
    };
    let path = PathBuf::from(&raw);
    guard(&path, ctx.paths)?;
    if !path.exists() {
        return Err("Файл уже отсутствует".into());
    }
    std::fs::remove_file(&path).map_err(|e| format!("Не удалось удалить файл: {e}"))?;
    Ok(format!("Удалён файл {}", path.display()))
}

fn clean_dir(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    if !finding.safe {
        return Err("Папка требует ручной проверки и не очищается автоматически".into());
    }
    let list: Vec<String> = finding
        .payload
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let paths: Vec<PathBuf> = if list.is_empty() {
        vec![PathBuf::from(&finding.object)]
    } else {
        list.into_iter().map(PathBuf::from).collect()
    };
    let mut removed = 0u64;
    let mut failed = 0u64;
    let mut freed = 0u64;
    for path in paths {
        if ctx.cancel.load(Ordering::Relaxed) {
            break;
        }
        if guard(&path, ctx.paths).is_err() || !path.exists() {
            continue;
        }
        let entries = match std::fs::read_dir(&path) {
            Ok(items) => items,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        for entry in entries.flatten() {
            let target = entry.path();
            let size = if target.is_dir() {
                util::dir_size(&target, ctx.cancel).0
            } else {
                util::file_size(&target)
            };
            let result = if target.is_dir() {
                std::fs::remove_dir_all(&target)
            } else {
                std::fs::remove_file(&target)
            };
            match result {
                Ok(()) => {
                    removed += 1;
                    freed += size;
                }
                Err(_) => failed += 1,
            }
        }
    }
    if removed == 0 && failed > 0 {
        return Err("Файлы заняты другой программой. Закройте её и повторите.".into());
    }
    Ok(format!(
        "Очищено {} объектов ({}), пропущено занятых: {failed}",
        removed,
        util::format_bytes(freed)
    ))
}

fn disable_autostart(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let kind = payload_str(finding, "kind");
    if kind == "startup_file" {
        let path = PathBuf::from(payload_str(finding, "path"));
        guard(&path, ctx.paths)?;
        if !path.exists() {
            return Err("Файл автозагрузки уже отсутствует".into());
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("startup");
        let target = ctx
            .paths
            .startup_backups
            .join(format!("{}-{}", timestamp(), safe_name(name)));
        move_path(&path, &target)?;
        return Ok(format!("Автозагрузка отключена, файл сохранён в {}", target.display()));
    }
    let key = payload_str(finding, "key");
    let name = payload_str(finding, "name");
    if key.is_empty() || name.is_empty() {
        return Err("Некорректные данные записи автозагрузки".into());
    }
    backup_registry(ctx, &key, &format!("autostart-{}", safe_name(&name)))?;
    util::reg_delete_value(&key, &name)?;
    Ok(format!("Запись автозагрузки «{name}» отключена (резервная копия создана)"))
}

fn delete_autostart(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    disable_autostart(finding, ctx)
}

fn backup_registry(ctx: &Ctx, key: &str, label: &str) -> Result<PathBuf, String> {
    let file = ctx
        .paths
        .registry_backups
        .join(format!("{}-{}.reg", timestamp(), safe_name(label)));
    util::reg_export(key, &file)?;
    Ok(file)
}

fn service_state(name: &str) -> (u32, String) {
    let output = util::run_command(
        "sc.exe",
        &["qc".into(), name.into()],
        Duration::from_secs(20),
    );
    let mut start = 4u32;
    let mut image = String::new();
    if let Ok(out) = output {
        for line in out.stdout.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("START_TYPE") {
                if value.contains("AUTO_START") {
                    start = 2;
                } else if value.contains("DEMAND_START") {
                    start = 3;
                } else if value.contains("DISABLED") {
                    start = 4;
                }
            }
            if let Some(value) = line.strip_prefix("BINARY_PATH_NAME") {
                image = value.trim().to_string();
            }
        }
    }
    (start, image)
}

fn disable_service(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let name = payload_str(finding, "name");
    if name.is_empty() {
        return Err("Не указано имя службы".into());
    }
    let (start, image) = service_state(&name);
    let backup = serde_json::json!({
        "name": name,
        "start": start,
        "image": image,
        "saved": util::now_human(),
    });
    let file = ctx
        .paths
        .backups
        .join(format!("service-{}-{}.json", timestamp(), safe_name(&name)));
    let _ = std::fs::write(
        &file,
        serde_json::to_vec_pretty(&backup).unwrap_or_default(),
    );
    let out = util::run_command(
        "sc.exe",
        &["config".into(), name.clone(), "start=".into(), "disabled".into()],
        Duration::from_secs(30),
    )?;
    if out.code.unwrap_or(1) != 0 {
        return Err(out.stderr.trim().to_string());
    }
    Ok(format!(
        "Служба «{name}» отключена. Резервная копия: {}",
        file.display()
    ))
}

fn delete_service(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let name = payload_str(finding, "name");
    if name.is_empty() {
        return Err("Не указано имя службы".into());
    }
    let (start, image) = service_state(&name);
    let backup = serde_json::json!({
        "name": name,
        "start": start,
        "image": image,
        "saved": util::now_human(),
    });
    let file = ctx
        .paths
        .backups
        .join(format!("service-{}-{}.json", timestamp(), safe_name(&name)));
    let _ = std::fs::write(
        &file,
        serde_json::to_vec_pretty(&backup).unwrap_or_default(),
    );
    let out = util::run_command(
        "sc.exe",
        &["delete".into(), name.clone()],
        Duration::from_secs(30),
    )?;
    if out.code.unwrap_or(1) != 0 {
        return Err(out.stderr.trim().to_string());
    }
    Ok(format!("Служба «{name}» удалена. Резервная копия: {}", file.display()))
}

fn task_command(finding: &Finding, ctx: &mut Ctx, disable: bool) -> Result<String, String> {
    let name = payload_str(finding, "name");
    let folder = payload_str(finding, "path");
    if name.is_empty() {
        return Err("Не указано имя задания".into());
    }
    let full = if folder.is_empty() || folder == "\\" {
        format!("\\{name}")
    } else {
        format!("{}{}", folder.trim_end_matches('\\'), format!("\\{name}"))
    };
    let xml = util::run_command(
        "schtasks.exe",
        &["/Query".into(), "/TN".into(), full.clone(), "/XML".into()],
        Duration::from_secs(30),
    )?;
    if xml.code.unwrap_or(1) == 0 {
        let file = ctx
            .paths
            .backups
            .join(format!("task-{}-{}.xml", timestamp(), safe_name(&name)));
        let _ = std::fs::write(&file, xml.stdout.as_bytes());
    }
    let args = if disable {
        vec!["/Change".into(), "/TN".into(), full.clone(), "/DISABLE".into()]
    } else {
        vec!["/Delete".into(), "/TN".into(), full.clone(), "/F".into()]
    };
    let out = util::run_command("schtasks.exe", &args, Duration::from_secs(30))?;
    if out.code.unwrap_or(1) != 0 {
        return Err(out.stderr.trim().lines().take(3).collect::<Vec<_>>().join(" "));
    }
    Ok(if disable {
        format!("Задание «{full}» отключено")
    } else {
        format!("Задание «{full}» удалено")
    })
}

fn delete_registry_key(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let key = payload_str(finding, "key");
    if key.is_empty() || !key.contains('\\') {
        return Err("Некорректный путь ветки реестра".into());
    }
    let backup = backup_registry(ctx, &key, finding.title.split(':').next().unwrap_or("key"))?;
    util::reg_delete_key(&key)?;
    Ok(format!(
        "Ветка удалена. Резервная копия: {}",
        backup.display()
    ))
}

fn delete_registry_value(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let key = payload_str(finding, "key");
    let name = payload_str(finding, "name");
    if key.is_empty() || name.is_empty() {
        return Err("Некорректные данные значения реестра".into());
    }
    backup_registry(ctx, &key, &format!("value-{}", safe_name(&name)))?;
    util::reg_delete_value(&key, &name)?;
    Ok(format!("Значение «{name}» удалено"))
}

fn uninstall(finding: &Finding, ctx: &mut Ctx) -> Result<String, String> {
    let command = payload_str(finding, "command");
    let quiet = payload_str(finding, "quiet");
    let name = payload_str(finding, "name");
    if command.is_empty() {
        return Err("У программы нет команды удаления".into());
    }
    if command.starts_with("msix:") {
        let full = command.trim_start_matches("msix:");
        let out = util::run_command(
            "powershell.exe",
            &[
                "-NoProfile".into(),
                "-Command".into(),
                format!(
                    "Remove-AppxPackage -Package {} -ErrorAction Stop",
                    util::ps_single(full)
                ),
            ],
            Duration::from_secs(300),
        )?;
        if out.code.unwrap_or(1) != 0 {
            return Err(out.stderr.trim().lines().take(3).collect::<Vec<_>>().join(" "));
        }
        return Ok(format!("Пакет «{name}» удалён"));
    }
    let command = if quiet.is_empty() { command } else { quiet };
    let Some((exe, args, _)) = util::parse_uninstall_command(&command) else {
        return Err("Не удалось разобрать команду удаления".into());
    };
    if !Path::new(&exe).exists() {
        return Err(format!("Деинсталлятор не найден: {exe}"));
    }
    ctx.log(format!("Запуск деинсталлятора: {exe}"));
    let status = std::process::Command::new(&exe)
        .args(&args)
        .status()
        .map_err(|e| format!("Не удалось запустить деинсталлятор: {e}"))?;
    if status.success() {
        Ok(format!("Деинсталлятор «{name}» завершён"))
    } else {
        Err(format!(
            "Деинсталлятор завершился с кодом {}",
            status.code().unwrap_or(-1)
        ))
    }
}
