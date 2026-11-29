mod dialogs;
mod pages;
mod theme;

pub use theme::Palette;

use crate::{
    model::{
        BlocklistInfo, Data, Finding, HistoryItem, InstalledApp, Module, Progress, QuarantineItem,
        ScanOutcome, Severity, Settings, Theme, UpdateStatus, WorkerEvent,
    },
    paths::Paths,
    reports, scan, store, tools, util,
    worker::{self, Job, JobKind},
};
use eframe::egui::{self, Align, Context, Frame, Layout, ScrollArea, vec2};
use rusqlite::Connection;
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    time::{Duration, Instant},
};
use theme::*;

const SIDEBAR: f32 = 236.0;
const TITLE: f32 = 40.0;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Home,
    Junk,
    Apps,
    Pup,
    Malware,
    Autostart,
    Registry,
    Browsers,
    Tools,
    Quarantine,
    History,
    Settings,
}

impl Page {
    pub const ALL: [Page; 12] = [
        Page::Home,
        Page::Junk,
        Page::Apps,
        Page::Pup,
        Page::Malware,
        Page::Autostart,
        Page::Registry,
        Page::Browsers,
        Page::Tools,
        Page::Quarantine,
        Page::History,
        Page::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            Page::Home => "Главная",
            Page::Junk => "Очистка мусора",
            Page::Apps => "Удаление программ",
            Page::Pup => "Рекламное ПО",
            Page::Malware => "Проверка на вирусы",
            Page::Autostart => "Автозагрузка",
            Page::Registry => "Реестр",
            Page::Browsers => "Браузеры",
            Page::Tools => "Инструменты",
            Page::Quarantine => "Карантин",
            Page::History => "История",
            Page::Settings => "Настройки",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Page::Home => "Состояние компьютера и быстрый запуск проверки",
            Page::Junk => "Временные файлы, кэши и корзина",
            Page::Apps => "Установленные программы и остатки удалённых приложений",
            Page::Pup => "Нежелательные и рекламные программы по базе ThodCleaner",
            Page::Malware => "Microsoft Defender, локальная база хешей и подписи",
            Page::Autostart => "Записи запуска, службы, задания и точки перехвата",
            Page::Registry => "Расширения оболочки, поиск и ассоциации файлов",
            Page::Browsers => "Расширения, политики, поиск и ярлыки браузеров",
            Page::Tools => "Обслуживание системы, HOSTS и блок-листы",
            Page::Quarantine => "Изолированные файлы с возможностью восстановления",
            Page::History => "Журнал действий, проверок и отчёты",
            Page::Settings => "Режим обнаружения, обновления и параметры",
        }
    }

    fn icon(self) -> char {
        match self {
            Page::Home => '\u{e80f}',
            Page::Junk => '\u{e74d}',
            Page::Apps => '\u{e71d}',
            Page::Pup => '\u{e72e}',
            Page::Malware => '\u{e7ba}',
            Page::Autostart => '\u{e945}',
            Page::Registry => '\u{e8a5}',
            Page::Browsers => '\u{e774}',
            Page::Tools => '\u{e90f}',
            Page::Quarantine => '\u{e785}',
            Page::History => '\u{e81c}',
            Page::Settings => '\u{e713}',
        }
    }

    fn module(self) -> Option<Module> {
        match self {
            Page::Junk => Some(Module::Junk),
            Page::Apps => Some(Module::Uninstall),
            Page::Pup => Some(Module::Pup),
            Page::Malware => Some(Module::Malware),
            Page::Autostart => Some(Module::Autostart),
            Page::Registry => Some(Module::Registry),
            Page::Browsers => Some(Module::Browser),
            _ => None,
        }
    }
}

struct Toast {
    title: String,
    detail: String,
    error: bool,
    at: Instant,
}

struct Pending {
    title: String,
    body: String,
    confirm: String,
    danger: bool,
    action: PendingAction,
}

enum PendingAction {
    Findings(Vec<Finding>),
    App(InstalledApp),
    ApplyHosts,
    RemoveHosts,
    RestoreHosts,
    DeleteQuarantine(String),
    RestoreQuarantine(String),
    Tool(tools::Tool),
}

pub struct App {
    paths: Paths,
    settings: Settings,
    db: Connection,
    page: Page,
    page_fade: f32,
    theme_light: bool,
    system_light: bool,
    theme_checked: Instant,

    findings: Vec<Finding>,
    selected: HashSet<String>,
    outcome: ScanOutcome,
    scan_modules: Vec<Module>,
    progress: Option<Progress>,
    jobs: Vec<Job>,
    log: Vec<String>,
    toasts: Vec<Toast>,
    pending: Option<Pending>,
    detail: Option<Finding>,
    filter: String,
    severity_filter: Option<Severity>,
    show_log: bool,

    apps: Vec<InstalledApp>,
    app_search: String,
    autostart: Vec<scan::autostart::AutoEntry>,
    browsers: Option<scan::browser::BrowserReport>,
    hosts: Option<scan::hosts::HostsState>,
    defender: Option<scan::malware::DefenderStatus>,
    quarantine: Vec<QuarantineItem>,
    history: Vec<HistoryItem>,
    update_status: UpdateStatus,
    blocklists: Vec<BlocklistInfo>,
    data_size: u64,

    tools_title: String,
    tools_text: String,
    exclusions_text: String,
    key_vt: String,
    key_ab: String,
    admin: bool,
    error: Option<String>,
    loading: HashSet<&'static str>,
    last_page: Option<Page>,
    report_format: reports::Format,
    save_flash: Option<Instant>,
    restore_created: bool,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        paths: Paths,
        mut settings: Settings,
    ) -> Self {
        let db = store::open_db(&paths.db).unwrap_or_else(|_| {
            Connection::open_in_memory().expect("встроенная база SQLite")
        });
        let _ = store::seed_pups(&db);
        scan::seed_hashes(&db);
        let system_light = system_is_light();
        let theme_light = match settings.theme {
            Theme::Dark => false,
            Theme::Light => true,
            Theme::System => system_light,
        };
        set_fonts(&cc.egui_ctx);
        set_style(&cc.egui_ctx, Palette::new(!theme_light));
        let update_status = store::update_status(&db);
        let mut app = Self {
            exclusions_text: settings.exclusions.join("\n"),
            key_vt: settings.virustotal_key.clone(),
            key_ab: settings.abusech_key.clone(),
            paths,
            settings,
            db,
            page: Page::Home,
            page_fade: 0.0,
            theme_light,
            system_light,
            theme_checked: Instant::now(),
            findings: Vec::new(),
            selected: HashSet::new(),
            outcome: ScanOutcome::default(),
            scan_modules: Vec::new(),
            progress: None,
            jobs: Vec::new(),
            log: Vec::new(),
            toasts: Vec::new(),
            pending: None,
            detail: None,
            filter: String::new(),
            severity_filter: None,
            show_log: false,
            apps: Vec::new(),
            app_search: String::new(),
            autostart: Vec::new(),
            browsers: None,
            hosts: None,
            defender: None,
            quarantine: Vec::new(),
            history: Vec::new(),
            update_status,
            blocklists: Vec::new(),
            data_size: 0,
            tools_title: String::new(),
            tools_text: String::new(),
            admin: util::is_admin(),
            error: None,
            loading: HashSet::new(),
            last_page: None,
            report_format: reports::Format::Html,
            save_flash: None,
            restore_created: false,
        };
        if app.settings.first_run {
            app.settings.first_run = false;
            app.save_settings();
        }
        app
    }

    fn palette(&self) -> Palette {
        Palette::new(!self.theme_light)
    }

    fn toast(&mut self, title: impl Into<String>, detail: impl Into<String>, error: bool) {
        self.toasts.push(Toast {
            title: title.into(),
            detail: detail.into(),
            error,
            at: Instant::now(),
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    fn save_settings(&mut self) {
        self.settings.exclusions = self
            .exclusions_text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.settings.virustotal_key = self.key_vt.clone();
        self.settings.abusech_key = self.key_ab.clone();
        if let Err(error) = store::save_settings(&self.paths, &self.settings) {
            self.error = Some(error);
        } else {
            self.save_flash = Some(Instant::now());
        }
    }

    fn scanning(&self) -> bool {
        self.jobs.iter().any(|j| j.kind == JobKind::Scan)
    }

    fn busy_clean(&self) -> bool {
        self.jobs
            .iter()
            .any(|j| matches!(j.kind, JobKind::Clean | JobKind::Uninstall))
    }

    fn start_scan(&mut self, ctx: &Context, modules: Vec<Module>) {
        if self.scanning() {
            return;
        }
        self.scan_modules = if modules.is_empty() {
            Module::ALL
                .iter()
                .copied()
                .filter(|m| *m != Module::System)
                .collect()
        } else {
            modules.clone()
        };
        self.findings
            .retain(|f| !self.scan_modules.contains(&f.module));
        self.selected.clear();
        self.progress = None;
        self.log.clear();
        self.log.push(format!(
            "Запуск проверки: {}",
            self.scan_modules
                .iter()
                .map(|m| m.label())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let job = worker::scan_job(
            ctx,
            self.settings.clone(),
            self.paths.clone(),
            self.scan_modules.clone(),
        );
        self.jobs.push(job);
    }

    fn cancel_jobs(&mut self) {
        for job in &self.jobs {
            job.cancel();
        }
        self.toast("Отмена", "Текущая операция будет остановлена.", false);
    }

    fn poll(&mut self, ctx: &Context) {
        if self.jobs.is_empty() {
            return;
        }
        let mut finished = vec![false; self.jobs.len()];
        let mut events = Vec::new();
        for (index, job) in self.jobs.iter().enumerate() {
            while let Ok(event) = job.rx.try_recv() {
                if matches!(event, WorkerEvent::Done) {
                    finished[index] = true;
                } else {
                    events.push(event);
                }
            }
        }
        for event in events {
            self.handle(ctx, event);
        }
        let mut index = 0;
        self.jobs.retain(|_| {
            let keep = !finished[index];
            index += 1;
            keep
        });
        if self.jobs.is_empty() {
            self.loading.clear();
        }
    }

    fn handle(&mut self, ctx: &Context, event: WorkerEvent) {
        match event {
            WorkerEvent::Progress(progress) => {
                self.progress = Some(progress);
            }
            WorkerEvent::Finding(finding) => {
                if !self.findings.iter().any(|f| f.id == finding.id) {
                    self.findings.push(finding);
                }
            }
            WorkerEvent::Log(text) => {
                self.log.push(text);
                if self.log.len() > 500 {
                    self.log.remove(0);
                }
            }
            WorkerEvent::ScanFinished(outcome) => {
                let modules = self.scan_modules.clone();
                self.findings.retain(|f| !modules.contains(&f.module));
                self.findings.extend(outcome.findings.iter().cloned());
                let mut merged = outcome.clone();
                merged.findings = self.findings.clone();
                self.outcome = merged;
                self.settings.last_scan = util::now_human();
                self.save_settings();
                self.progress = None;
                let threats = self
                    .findings
                    .iter()
                    .filter(|f| f.severity >= Severity::High)
                    .count();
                self.toast(
                    "Проверка завершена",
                    format!(
                        "Найдено {} объектов, из них требующих внимания: {threats}.",
                        self.findings.len()
                    ),
                    false,
                );
            }
            WorkerEvent::CleanFinished(outcome) => {
                let fixed: HashSet<String> = outcome.fixed_ids.iter().cloned().collect();
                self.findings.retain(|f| !fixed.contains(&f.id));
                self.selected.retain(|id| !fixed.contains(id));
                let detail = if outcome.failed > 0 {
                    format!(
                        "Исправлено: {}. Не удалось: {}. {}",
                        outcome.fixed,
                        outcome.failed,
                        outcome.errors.first().cloned().unwrap_or_default()
                    )
                } else {
                    format!(
                        "Исправлено объектов: {}. Освобождено: {}.",
                        outcome.fixed,
                        util::format_bytes(outcome.freed)
                    )
                };
                self.toast(
                    if outcome.failed > 0 {
                        "Выполнено с замечаниями"
                    } else {
                        "Готово"
                    },
                    detail,
                    outcome.failed > 0,
                );
                self.progress = None;
            }
            WorkerEvent::UpdateFinished(outcome) => {
                if outcome.ok {
                    self.toast(
                        "Базы обновлены",
                        format!(
                            "Программ в базе: {}. Доменов: {}.",
                            outcome.pup_count,
                            util::format_count(outcome.domains as u64)
                        ),
                        false,
                    );
                } else {
                    self.toast(
                        "Обновление не завершено",
                        outcome
                            .errors
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "Не удалось загрузить источники.".into()),
                        true,
                    );
                }
                for message in outcome.messages {
                    self.log.push(message);
                }
                self.loading.remove("updates");
                self.loading.remove("blocklists");
            }
            WorkerEvent::UninstallFinished(outcome) => {
                self.toast(
                    if outcome.success {
                        "Программа удалена"
                    } else {
                        "Удаление не завершено"
                    },
                    format!(
                        "{}. {}",
                        outcome.name,
                        outcome.message
                    ),
                    !outcome.success,
                );
                if !outcome.leftovers.is_empty() {
                    let count = outcome.leftovers.len();
                    self.findings.extend(outcome.leftovers);
                    self.toast(
                        "Остатки",
                        format!("Найдено {count} возможных остатков. Проверьте раздел «Удаление программ»."),
                        false,
                    );
                }
                self.loading.remove("apps");
                let job = worker::load_apps(ctx);
                self.jobs.push(job);
            }
            WorkerEvent::ToolFinished(outcome) => {
                self.tools_title = outcome.title.clone();
                self.tools_text = outcome.text.clone();
                self.toast(
                    if outcome.ok {
                        "Готово"
                    } else {
                        "Не удалось выполнить"
                    },
                    outcome.title,
                    !outcome.ok,
                );
            }
            WorkerEvent::Data(data) => self.handle_data(data),
            WorkerEvent::Toast {
                title,
                detail,
                error,
            } => self.toast(title, detail, error),
            WorkerEvent::Error(error) => {
                self.toast("Ошибка", error.clone(), true);
                self.log.push(format!("Ошибка: {error}"));
            }
            WorkerEvent::Done => {}
        }
    }

    fn handle_data(&mut self, data: Data) {
        match data {
            Data::Apps(apps) => {
                self.apps = apps;
                self.loading.remove("apps");
            }
            Data::Autostart(entries) => {
                self.autostart = entries;
                self.loading.remove("autostart");
            }
            Data::Browsers(report) => {
                self.browsers = Some(*report);
                self.loading.remove("browsers");
            }
            Data::Hosts(state) => {
                self.hosts = Some(*state);
                self.loading.remove("hosts");
            }
            Data::Defender(status) => {
                self.defender = Some(status);
                self.loading.remove("defender");
            }
            Data::History(items) => {
                self.history = items;
                self.loading.remove("history");
            }
            Data::Quarantine(items) => {
                self.quarantine = items;
                self.loading.remove("quarantine");
            }
            Data::Updates(status) => {
                self.update_status = status;
                self.loading.remove("updates");
            }
            Data::Blocklists(rows) => {
                self.blocklists = rows;
                self.loading.remove("blocklists");
            }
            Data::DiskUsage(size) => {
                self.data_size = size;
                self.loading.remove("disk");
            }
        }
    }

    fn ensure_data(&mut self, ctx: &Context) {
        match self.page {
            Page::Home => {
                if self.defender.is_none() && self.loading.insert("defender") {
                    self.jobs.push(worker::load_defender(ctx));
                }
                if self.update_status.last_check.is_empty() && self.loading.insert("updates") {
                    self.jobs.push(worker::update_status(ctx, self.paths.clone()));
                }
                if self.settings.auto_update
                    && self.settings.update_on_start
                    && self.update_status.last_success.is_empty()
                    && !self.loading.contains("updates")
                {
                    self.loading.insert("updates");
                    self.jobs.push(worker::update_job(
                        ctx,
                        self.settings.clone(),
                        self.paths.clone(),
                    ));
                }
            }
            Page::Apps => {
                if self.apps.is_empty() && self.loading.insert("apps") {
                    self.jobs.push(worker::load_apps(ctx));
                }
            }
            Page::Autostart => {
                if self.autostart.is_empty() && self.loading.insert("autostart") {
                    self.jobs.push(worker::load_autostart(ctx));
                }
            }
            Page::Browsers => {
                if self.browsers.is_none() && self.loading.insert("browsers") {
                    self.jobs.push(worker::load_browsers(ctx, self.settings.clone()));
                }
            }
            Page::Malware => {
                if self.defender.is_none() && self.loading.insert("defender") {
                    self.jobs.push(worker::load_defender(ctx));
                }
            }
            Page::Tools => {
                if self.hosts.is_none() && self.loading.insert("hosts") {
                    self.jobs.push(worker::load_hosts(ctx));
                }
                if self.blocklists.is_empty() && self.loading.insert("blocklists") {
                    self.jobs.push(worker::update_status(ctx, self.paths.clone()));
                }
                if self.data_size == 0 && self.loading.insert("disk") {
                    self.jobs.push(worker::load_disk_usage(ctx, self.paths.clone()));
                }
            }
            Page::Quarantine | Page::History => {
                if self.history.is_empty() && self.loading.insert("history") {
                    self.jobs.push(worker::load_history(ctx, self.paths.clone()));
                }
            }
            Page::Settings => {
                if self.blocklists.is_empty() && self.loading.insert("blocklists") {
                    self.jobs.push(worker::update_status(ctx, self.paths.clone()));
                }
            }
            _ => {}
        }
    }

    fn counts(&self) -> BTreeMap<Module, usize> {
        let mut map = BTreeMap::new();
        for finding in &self.findings {
            *map.entry(finding.module).or_insert(0) += 1;
        }
        map
    }

    fn page_count(&self, page: Page) -> usize {
        match page.module() {
            Some(module) => self.findings.iter().filter(|f| f.module == module).count(),
            None => match page {
                Page::Home => self.findings.len(),
                Page::Quarantine => self.quarantine.iter().filter(|q| !q.restored).count(),
                Page::Tools => self
                    .hosts
                    .as_ref()
                    .map(|h| h.entries.iter().filter(|e| e.managed).count())
                    .unwrap_or(0),
                _ => 0,
            },
        }
    }

    fn filtered(&self, module: Option<Module>) -> Vec<Finding> {
        let needle = self.filter.trim().to_lowercase();
        self.findings
            .iter()
            .filter(|f| module.map(|m| f.module == m).unwrap_or(true))
            .filter(|f| {
                self.severity_filter
                    .map(|s| f.severity == s)
                    .unwrap_or(true)
            })
            .filter(|f| {
                needle.is_empty()
                    || f.title.to_lowercase().contains(&needle)
                    || f.reason.to_lowercase().contains(&needle)
                    || f.object.to_lowercase().contains(&needle)
                    || f.category.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    fn apply_hosts(&mut self, ctx: &Context) {
        let lists = self.selected_lists();
        if lists.is_empty() {
            self.toast(
                "Блок-листы",
                "Сначала обновите списки в настройках или инструментах.",
                true,
            );
            return;
        }
        let keys: Vec<&str> = lists.iter().map(|l| l.list.as_str()).collect();
        let domains = store::domains_for_lists(&self.db, &keys);
        if domains.is_empty() {
            self.toast("HOSTS", "В базе нет доменов. Обновите блок-листы.", true);
            return;
        }
        let exclusions = self.settings.exclusions_normalized();
        match scan::hosts::apply(&self.paths, &domains, &exclusions, 150_000) {
            Ok((count, backup)) => {
                self.toast(
                    "HOSTS обновлён",
                    format!(
                        "Записей: {}. Резервная копия: {}.",
                        util::format_count(count as u64),
                        backup.file_name().and_then(|s| s.to_str()).unwrap_or("")
                    ),
                    false,
                );
                self.reload_hosts(ctx);
            }
            Err(error) => self.toast("HOSTS", error, true),
        }
    }

    fn selected_lists(&self) -> Vec<BlocklistInfo> {
        let selection = self.settings.blocklists;
        self.blocklists
            .iter()
            .filter(|row| row.count > 0)
            .filter(|row| match row.list.as_str() {
                "stevenblack" | "hagezi-pro" | "oisd" | "adaway" => {
                    selection.ads || selection.trackers
                }
                "hagezi-tif" => selection.phishing || selection.malware || selection.pup,
                _ => false,
            })
            .cloned()
            .collect()
    }

    fn reload_hosts(&mut self, ctx: &Context) {
        self.loading.insert("hosts");
        self.jobs.push(worker::load_hosts(ctx));
    }

    fn selected_findings(&self) -> Vec<Finding> {
        self.findings
            .iter()
            .filter(|f| self.selected.contains(&f.id))
            .cloned()
            .collect()
    }

    fn select_safe(&mut self, module: Option<Module>) {
        for finding in &self.findings {
            if finding.action == crate::model::ActionKind::None {
                continue;
            }
            if module.map(|m| finding.module == m).unwrap_or(true)
                && finding.safe
                && finding.severity <= Severity::Medium
            {
                self.selected.insert(finding.id.clone());
            }
        }
    }

    fn export(&mut self, format: reports::Format) {
        let mut outcome = self.outcome.clone();
        outcome.findings = self.findings.clone();
        match reports::export(&self.paths, &outcome, &self.settings, format) {
            Ok(path) => {
                self.toast(
                    "Отчёт сохранён",
                    path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("отчёт")
                        .to_string(),
                    false,
                );
                let _ = util::open_folder(&path);
            }
            Err(error) => self.toast("Отчёт", error, true),
        }
    }

    fn confirm(&mut self, pending: Pending) {
        self.pending = Some(pending);
    }

    fn check_file(&mut self, ctx: &Context) {
        if self.loading.contains("hash") {
            return;
        }
        let Some(file) = rfd::FileDialog::new()
            .set_title("Проверить файл по базам")
            .pick_file()
        else {
            return;
        };
        self.loading.insert("hash");
        self.jobs.push(worker::hash_job(
            ctx,
            self.paths.clone(),
            self.settings.clone(),
            file,
        ));
    }

    fn run_pending(&mut self, ctx: &Context, action: PendingAction) {
        match action {
            PendingAction::Findings(findings) => {
                if findings.is_empty() {
                    return;
                }
                let restore = self.settings.create_restore_point && !self.restore_created;
                if restore {
                    self.restore_created = true;
                }
                self.jobs.push(worker::clean_job(
                    ctx,
                    self.paths.clone(),
                    findings,
                    restore,
                ));
            }
            PendingAction::App(app) => {
                self.jobs
                    .push(worker::uninstall_job(ctx, self.paths.clone(), app));
            }
            PendingAction::ApplyHosts => self.apply_hosts(ctx),
            PendingAction::RemoveHosts => match scan::hosts::remove_managed(&self.paths) {
                Ok(backup) => {
                    self.toast(
                        "HOSTS",
                        format!(
                            "Записи ThodCleaner удалены. Копия: {}",
                            backup.file_name().and_then(|s| s.to_str()).unwrap_or("")
                        ),
                        false,
                    );
                    self.reload_hosts(ctx);
                }
                Err(error) => self.toast("HOSTS", error, true),
            },
            PendingAction::RestoreHosts => match scan::hosts::restore_latest(&self.paths) {
                Ok(message) => {
                    self.toast("HOSTS", message, false);
                    self.reload_hosts(ctx);
                }
                Err(error) => self.toast("HOSTS", error, true),
            },
            PendingAction::DeleteQuarantine(id) => {
                let item = self.quarantine.iter().find(|q| q.id == id).cloned();
                if let Some(item) = item {
                    let path = PathBuf::from(&item.stored);
                    let _ = if path.is_dir() {
                        std::fs::remove_dir_all(&path)
                    } else {
                        std::fs::remove_file(&path)
                    };
                    let _ = std::fs::remove_file(self.paths.quarantine.join(format!("{id}.json")));
                    let _ = store::remove_quarantine(&self.db, &id);
                    self.quarantine.retain(|q| q.id != id);
                    self.toast("Карантин", "Файл удалён безвозвратно.", false);
                }
            }
            PendingAction::RestoreQuarantine(id) => {
                let item = self.quarantine.iter().find(|q| q.id == id).cloned();
                if let Some(item) = item {
                    let source = PathBuf::from(&item.stored);
                    let target = PathBuf::from(&item.original);
                    if !source.exists() {
                        self.toast("Карантин", "Файл карантина не найден.", true);
                        return;
                    }
                    if target.exists() {
                        self.toast(
                            "Карантин",
                            format!("Файл уже существует: {}", target.display()),
                            true,
                        );
                        return;
                    }
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::rename(&source, &target) {
                        Ok(()) => {
                            let _ = store::mark_restored(&self.db, &id);
                            if let Some(entry) = self.quarantine.iter_mut().find(|q| q.id == id) {
                                entry.restored = true;
                            }
                            self.toast(
                                "Карантин",
                                format!("Восстановлено: {}", target.display()),
                                false,
                            );
                        }
                        Err(error) => self.toast("Карантин", error.to_string(), true),
                    }
                }
            }
            PendingAction::Tool(tool) => {
                self.jobs.push(worker::tool_job(
                    ctx,
                    self.settings.clone(),
                    self.paths.clone(),
                    tool,
                ));
            }
        }
    }
}

pub(super) fn system_is_light() -> bool {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|key| key.get_value::<u32, _>("AppsUseLightTheme"))
        .map(|value| value == 1)
        .unwrap_or(false)
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        if self.settings.theme == Theme::System && self.theme_checked.elapsed() > Duration::from_secs(2)
        {
            self.theme_checked = Instant::now();
            let light = system_is_light();
            if light != self.system_light {
                self.system_light = light;
                self.theme_light = light;
                set_style(ctx, Palette::new(!light));
            }
        }
        let viewport = ctx.input(|i| i.viewport().clone());
        self.settings.maximized = viewport.maximized.unwrap_or(false);
        if !self.settings.maximized {
            if let Some(rect) = viewport.inner_rect.filter(|r| r.is_positive()) {
                self.settings.window_w = rect.width();
                self.settings.window_h = rect.height();
            }
        }
        self.ensure_data(ctx);
        let p = self.palette();
        self.title_bar(ctx, p);
        self.sidebar(ctx, p);
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(p.canvas))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().rect_filled(rect, 0, p.canvas);
                let mut child = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(rect.shrink2(vec2(22.0, 16.0)))
                        .layout(Layout::top_down(Align::Min)),
                );
                self.header(&mut child, p);
                child.add_space(10.0);
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(&mut child, |ui| {
                        self.page_body(ui, p);
                        ui.add_space(24.0);
                    });
            });
        self.dialogs(ctx, p);
        self.draw_toasts(ctx, p);
        if !self.jobs.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(90));
        }
        if self.page != Page::Home && self.page_fade < 1.0 {
            self.page_fade = (self.page_fade + 0.12).min(1.0);
            ctx.request_repaint();
        }
        if self.toasts.iter().any(|t| t.at.elapsed() < Duration::from_secs(6)) {
            ctx.request_repaint_after(Duration::from_millis(400));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_settings();
    }
}
