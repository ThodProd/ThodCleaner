use crate::{
    actions,
    model::{Data, Finding, InstalledApp, Settings, WorkerEvent},
    paths::Paths,
    scan::{self, autostart, browser, hosts, malware, uninstall},
    store, tools, updates,
};
use eframe::egui::Context;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JobKind {
    Scan,
    Clean,
    Update,
    Uninstall,
    Tool,
    Data,
}

pub struct Job {
    pub rx: Receiver<WorkerEvent>,
    pub cancel: Arc<AtomicBool>,
    pub kind: JobKind,
    pub label: String,
}

impl Job {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn spawn(
    ctx: &Context,
    kind: JobKind,
    label: impl Into<String>,
    work: impl FnOnce(&Context, Arc<AtomicBool>, Sender<WorkerEvent>) + Send + 'static,
) -> Job {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let context = ctx.clone();
    thread::spawn(move || {
        let sender = tx.clone();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            work(&context, flag, sender);
        }));
        let _ = tx.send(WorkerEvent::Done);
        context.request_repaint();
    });
    Job {
        rx,
        cancel,
        kind,
        label: label.into(),
    }
}

pub fn scan_job(
    ctx: &Context,
    settings: Settings,
    paths: Paths,
    modules: Vec<crate::model::Module>,
) -> Job {
    let title = if modules.len() == 1 {
        format!("Проверка: {}", modules[0].label())
    } else {
        "Полная проверка".to_string()
    };
    spawn(ctx, JobKind::Scan, title, move |context, cancel, tx| {
        scan::run_scan(settings, paths, modules, &cancel, &tx);
        context.request_repaint();
    })
}

pub fn clean_job(
    ctx: &Context,
    paths: Paths,
    findings: Vec<Finding>,
    restore_point: bool,
) -> Job {
    spawn(ctx, JobKind::Clean, "Исправление", move |context, cancel, tx| {
        let conn = match store::open_db(&paths.db) {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(WorkerEvent::Error(e));
                return;
            }
        };
        if restore_point {
            let _ = tx.send(WorkerEvent::Log(
                "Создание точки восстановления перед исправлением…".into(),
            ));
            match crate::util::create_restore_point("ThodCleaner: перед исправлением") {
                Ok(message) => {
                    let _ = tx.send(WorkerEvent::Log(message));
                }
                Err(error) => {
                    let _ = tx.send(WorkerEvent::Log(format!(
                        "Точка восстановления не создана: {error}"
                    )));
                }
            }
        }
        let outcome = actions::run(&findings, &paths, &conn, &tx, &cancel);
        let _ = tx.send(WorkerEvent::CleanFinished(outcome));
        context.request_repaint();
    })
}

pub fn update_job(ctx: &Context, settings: Settings, paths: Paths) -> Job {
    spawn(ctx, JobKind::Update, "Обновление баз", move |context, cancel, tx| {
        let outcome = updates::update_all(&settings, &paths, &cancel, &tx);
        let _ = tx.send(WorkerEvent::UpdateFinished(outcome));
        context.request_repaint();
    })
}

pub fn uninstall_job(ctx: &Context, paths: Paths, app: InstalledApp) -> Job {
    let name = app.name.clone();
    spawn(
        ctx,
        JobKind::Uninstall,
        format!("Удаление: {name}"),
        move |context, _cancel, tx| {
            let conn = match store::open_db(&paths.db) {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(WorkerEvent::Error(e));
                    return;
                }
            };
            let command = if app.quiet_uninstall.is_empty() {
                app.uninstall.clone()
            } else {
                app.quiet_uninstall.clone()
            };
            if command.is_empty() {
                let _ = tx.send(WorkerEvent::UninstallFinished(crate::model::UninstallOutcome {
                    name: app.name.clone(),
                    success: false,
                    message: "У программы нет команды удаления.".into(),
                    leftovers: Vec::new(),
                }));
                return;
            }
            let mut message = String::new();
            let mut success = false;
            if command.starts_with("msix:") {
                let full = command.trim_start_matches("msix:").to_string();
                let out = crate::util::run_command(
                    "powershell.exe",
                    &[
                        "-NoProfile".into(),
                        "-Command".into(),
                        format!(
                            "Remove-AppxPackage -Package {} -ErrorAction Stop",
                            crate::util::ps_single(&full)
                        ),
                    ],
                    std::time::Duration::from_secs(600),
                );
                match out {
                    Ok(out) if out.code.unwrap_or(1) == 0 => {
                        success = true;
                        message = "Пакет удалён.".into();
                    }
                    Ok(out) => {
                        message = out
                            .stderr
                            .trim()
                            .lines()
                            .take(4)
                            .collect::<Vec<_>>()
                            .join(" ");
                    }
                    Err(e) => message = e,
                }
            } else if let Some((exe, args, _)) = crate::util::parse_uninstall_command(&command) {
                let _ = tx.send(WorkerEvent::Log(format!("Запуск: {exe}")));
                match std::process::Command::new(&exe).args(&args).status() {
                    Ok(status) if status.success() => {
                        success = true;
                        message = "Деинсталлятор завершён.".into();
                    }
                    Ok(status) => {
                        message = format!(
                            "Деинсталлятор завершился с кодом {}",
                            status.code().unwrap_or(-1)
                        )
                    }
                    Err(e) => message = format!("Не удалось запустить деинсталлятор: {e}"),
                }
            } else {
                message = "Не удалось разобрать команду удаления.".into();
            }
            let leftovers = if success {
                uninstall::leftovers_for(&app)
            } else {
                Vec::new()
            };
            let _ = store::add_history(
                &conn,
                "uninstall",
                &format!("Удаление: {}", app.name),
                &message,
                success,
            );
            let _ = tx.send(WorkerEvent::UninstallFinished(crate::model::UninstallOutcome {
                name: app.name.clone(),
                success,
                message,
                leftovers,
            }));
            context.request_repaint();
        },
    )
}

pub fn tool_job(ctx: &Context, settings: Settings, paths: Paths, tool: tools::Tool) -> Job {
    spawn(ctx, JobKind::Tool, tool.title(), move |context, _cancel, tx| {
        let outcome = tools::run(tool, &paths, &settings);
        let _ = tx.send(WorkerEvent::ToolFinished(outcome));
        context.request_repaint();
    })
}

pub fn load_apps(ctx: &Context) -> Job {
    spawn(ctx, JobKind::Data, "Список программ", move |context, _cancel, tx| {
        let apps = uninstall::installed_apps();
        let _ = tx.send(WorkerEvent::Data(Data::Apps(apps)));
        context.request_repaint();
    })
}

pub fn load_autostart(ctx: &Context) -> Job {
    spawn(ctx, JobKind::Data, "Автозагрузка", move |context, _cancel, tx| {
        let entries = autostart::collect();
        let _ = tx.send(WorkerEvent::Data(Data::Autostart(entries)));
        context.request_repaint();
    })
}

pub fn load_browsers(ctx: &Context, settings: Settings) -> Job {
    spawn(ctx, JobKind::Data, "Браузеры", move |context, _cancel, tx| {
        let report = browser::inspect(&settings);
        let _ = tx.send(WorkerEvent::Data(Data::Browsers(Box::new(report))));
        context.request_repaint();
    })
}

pub fn load_hosts(ctx: &Context) -> Job {
    spawn(ctx, JobKind::Data, "HOSTS", move |context, _cancel, tx| {
        let state = hosts::read_state();
        let _ = tx.send(WorkerEvent::Data(Data::Hosts(Box::new(state))));
        context.request_repaint();
    })
}

pub fn load_defender(ctx: &Context) -> Job {
    spawn(ctx, JobKind::Data, "Microsoft Defender", move |context, _cancel, tx| {
        let status = malware::defender_status();
        let _ = tx.send(WorkerEvent::Data(Data::Defender(status)));
        context.request_repaint();
    })
}

pub fn load_history(ctx: &Context, paths: Paths) -> Job {
    spawn(ctx, JobKind::Data, "История", move |context, _cancel, tx| {
        if let Ok(conn) = store::open_db(&paths.db) {
            let history = store::history(&conn, 500);
            let quarantine = store::quarantine_items(&conn);
            let _ = tx.send(WorkerEvent::Data(Data::History(history)));
            let _ = tx.send(WorkerEvent::Data(Data::Quarantine(quarantine)));
            let _ = tx.send(WorkerEvent::Data(Data::Updates(store::update_status(&conn))));
            let _ = tx.send(WorkerEvent::Data(Data::Blocklists(updates::blocklist_rows(&conn))));
        }
        context.request_repaint();
    })
}

pub fn load_quarantine(ctx: &Context, paths: Paths) -> Job {
    spawn(ctx, JobKind::Data, "Карантин", move |context, _cancel, tx| {
        if let Ok(conn) = store::open_db(&paths.db) {
            let _ = tx.send(WorkerEvent::Data(Data::Quarantine(
                store::quarantine_items(&conn),
            )));
        }
        context.request_repaint();
    })
}

pub fn load_disk_usage(ctx: &Context, paths: Paths) -> Job {
    spawn(ctx, JobKind::Data, "Размер данных", move |context, _cancel, tx| {
        let size = tools::data_dir_size(&paths);
        let _ = tx.send(WorkerEvent::Data(Data::DiskUsage(size)));
        context.request_repaint();
    })
}

pub fn update_status(ctx: &Context, paths: Paths) -> Job {
    spawn(ctx, JobKind::Data, "Состояние баз", move |context, _cancel, tx| {
        if let Ok(conn) = store::open_db(&paths.db) {
            let _ = tx.send(WorkerEvent::Data(Data::Updates(store::update_status(&conn))));
            let _ = tx.send(WorkerEvent::Data(Data::Blocklists(updates::blocklist_rows(&conn))));
        }
        context.request_repaint();
    })
}

pub fn hash_job(ctx: &Context, paths: Paths, settings: Settings, file: std::path::PathBuf) -> Job {
    spawn(ctx, JobKind::Data, "Проверка файла", move |context, cancel, tx| {
        let name = file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("файл")
            .to_string();
        let result = (|| -> Result<String, String> {
            let meta = std::fs::metadata(&file).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
            if !meta.is_file() {
                return Err("Выбранный объект не является файлом.".into());
            }
            if meta.len() > 512 * 1024 * 1024 {
                return Err("Файл больше 512 МБ: проверка по базам недоступна.".into());
            }
            let hash = crate::util::sha256_file(&file, &cancel)?;
            let mut lines = vec![format!("Файл: {}", file.display())];
            lines.push(format!("Размер: {}", crate::util::format_bytes(meta.len())));
            lines.push(format!("SHA-256: {hash}"));
            if let Ok(conn) = store::open_db(&paths.db) {
                match store::lookup_hash(&conn, &hash) {
                    Some(info) => lines.push(format!("Локальная база: {info}")),
                    None => lines.push("Локальная база: совпадений нет.".into()),
                }
                let _ = store::add_history(
                    &conn,
                    "hash",
                    "Проверка файла по базам",
                    &format!("{} · {hash}", file.display()),
                    true,
                );
            }
            if settings.virustotal_key.is_empty() {
                lines.push("VirusTotal: ключ не задан в настройках.".into());
            } else {
                match malware::lookup_virustotal(&hash, &settings.virustotal_key) {
                    Ok(text) => lines.push(text),
                    Err(error) => lines.push(format!("VirusTotal: {error}")),
                }
            }
            if settings.abusech_key.is_empty() {
                lines.push("MalwareBazaar: ключ не задан в настройках.".into());
            } else {
                match malware::lookup_malwarebazaar(&hash, &settings.abusech_key) {
                    Ok(text) => lines.push(text),
                    Err(error) => lines.push(format!("MalwareBazaar: {error}")),
                }
            }
            Ok(lines.join("\n"))
        })();
        match result {
            Ok(text) => {
                let _ = tx.send(WorkerEvent::Log(text.clone()));
                let _ = tx.send(WorkerEvent::Toast {
                    title: format!("Проверка: {name}"),
                    detail: text,
                    error: false,
                });
            }
            Err(error) => {
                let _ = tx.send(WorkerEvent::Toast {
                    title: format!("Проверка: {name}"),
                    detail: error,
                    error: true,
                });
            }
        }
        context.request_repaint();
    })
}
