use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const APP_NAME: &str = "ThodCleaner";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_ID: &str = "thodcleaner";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Debug, Default)]
pub enum Module {
    #[default]
    System,
    Junk,
    Uninstall,
    Pup,
    Autostart,
    Browser,
    Registry,
    Hosts,
    Malware,
}

impl Module {
    pub const ALL: [Module; 9] = [
        Module::System,
        Module::Junk,
        Module::Uninstall,
        Module::Pup,
        Module::Autostart,
        Module::Browser,
        Module::Registry,
        Module::Hosts,
        Module::Malware,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Module::System => "Система",
            Module::Junk => "Мусор",
            Module::Uninstall => "Программы",
            Module::Pup => "Рекламное ПО",
            Module::Autostart => "Автозагрузка",
            Module::Browser => "Браузеры",
            Module::Registry => "Реестр",
            Module::Hosts => "HOSTS",
            Module::Malware => "Угрозы",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Module::System => "system",
            Module::Junk => "junk",
            Module::Uninstall => "uninstall",
            Module::Pup => "pup",
            Module::Autostart => "autostart",
            Module::Browser => "browser",
            Module::Registry => "registry",
            Module::Hosts => "hosts",
            Module::Malware => "malware",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Debug)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Информация",
            Severity::Low => "Низкий",
            Severity::Medium => "Средний",
            Severity::High => "Высокий",
            Severity::Critical => "Критический",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Severity::Info => "Инфо",
            Severity::Low => "Низкий",
            Severity::Medium => "Средний",
            Severity::High => "Высокий",
            Severity::Critical => "Критично",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
pub enum ActionKind {
    #[default]
    None,
    QuarantineFile,
    DeleteFile,
    DeleteDir,
    EmptyRecycleBin,
    DisableAutostart,
    DeleteAutostart,
    DisableService,
    DeleteService,
    DisableTask,
    DeleteTask,
    DeleteRegistryKey,
    DeleteRegistryValue,
    RemoveBrowserPolicy,
    Uninstall,
    RestoreHosts,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::None => "Только просмотр",
            ActionKind::QuarantineFile => "В карантин",
            ActionKind::DeleteFile => "Удалить файл",
            ActionKind::DeleteDir => "Очистить папку",
            ActionKind::EmptyRecycleBin => "Очистить корзину",
            ActionKind::DisableAutostart => "Отключить",
            ActionKind::DeleteAutostart => "Удалить запись",
            ActionKind::DisableService => "Отключить службу",
            ActionKind::DeleteService => "Удалить службу",
            ActionKind::DisableTask => "Отключить задание",
            ActionKind::DeleteTask => "Удалить задание",
            ActionKind::DeleteRegistryKey => "Удалить ветку",
            ActionKind::DeleteRegistryValue => "Удалить значение",
            ActionKind::RemoveBrowserPolicy => "Удалить политику",
            ActionKind::Uninstall => "Удалить программу",
            ActionKind::RestoreHosts => "Восстановить HOSTS",
        }
    }

    pub fn destructive(self) -> bool {
        matches!(
            self,
            ActionKind::DeleteFile
                | ActionKind::DeleteDir
                | ActionKind::EmptyRecycleBin
                | ActionKind::DeleteAutostart
                | ActionKind::DeleteService
                | ActionKind::DeleteTask
                | ActionKind::DeleteRegistryKey
                | ActionKind::DeleteRegistryValue
                | ActionKind::RemoveBrowserPolicy
                | ActionKind::Uninstall
                | ActionKind::RestoreHosts
        )
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Finding {
    pub id: String,
    pub module: Module,
    pub title: String,
    pub object: String,
    pub category: String,
    pub severity: Severity,
    pub reason: String,
    pub source: String,
    pub recommendation: String,
    pub action: ActionKind,
    pub size: u64,
    pub confidence: u8,
    /// Безопасно исправлять автоматически, без дополнительного разбора.
    pub safe: bool,
    pub details: Vec<(String, String)>,
    #[serde(default)]
    pub payload: serde_json::Value,
}

impl Finding {
    pub fn new(module: Module, title: impl Into<String>, object: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            module,
            title: title.into(),
            object: object.into(),
            category: "Система".into(),
            severity: Severity::Info,
            reason: String::new(),
            source: "ThodCleaner".into(),
            recommendation: String::new(),
            action: ActionKind::None,
            size: 0,
            confidence: 100,
            safe: false,
            details: Vec::new(),
            payload: serde_json::Value::Null,
        }
    }

    pub fn with(
        mut self,
        category: &str,
        severity: Severity,
        reason: impl Into<String>,
        source: impl Into<String>,
        recommendation: impl Into<String>,
        action: ActionKind,
        safe: bool,
    ) -> Self {
        self.category = category.into();
        self.severity = severity;
        self.reason = reason.into();
        self.source = source.into();
        self.recommendation = recommendation.into();
        self.action = action;
        self.safe = safe;
        self
    }

    pub fn detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.push((key.into(), value.into()));
        self
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct ScanOutcome {
    pub started: String,
    pub finished: String,
    pub duration_ms: u64,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub scanned_files: u64,
    pub scanned_programs: u64,
    pub scanned_objects: u64,
}

impl ScanOutcome {
    pub fn reclaimable(&self) -> u64 {
        self.findings.iter().map(|f| f.size).sum()
    }

    pub fn count(&self, module: Module) -> usize {
        self.findings.iter().filter(|f| f.module == module).count()
    }

    pub fn by_severity(&self) -> BTreeMap<Severity, usize> {
        let mut map = BTreeMap::new();
        for f in &self.findings {
            *map.entry(f.severity).or_insert(0) += 1;
        }
        map
    }

    pub fn safe_count(&self) -> usize {
        self.findings.iter().filter(|f| f.safe).count()
    }

    pub fn summary_json(&self) -> serde_json::Value {
        serde_json::json!({
            "started": self.started,
            "finished": self.finished,
            "durationMs": self.duration_ms,
            "findings": self.findings.len(),
            "reclaimable": self.reclaimable(),
            "errors": self.errors.len(),
            "byModule": Module::ALL.iter().map(|m| (m.key(), self.count(*m))).collect::<BTreeMap<_,_>>(),
            "bySeverity": self.by_severity().iter().map(|(k,v)| (format!("{k:?}"), v)).collect::<BTreeMap<_,_>>(),
        })
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Progress {
    pub module: Module,
    pub label: String,
    pub current: String,
    pub done: u64,
    pub total: u64,
    pub fraction: f32,
}

#[derive(Clone, Debug)]
pub enum Data {
    Apps(Vec<InstalledApp>),
    Autostart(Vec<crate::scan::autostart::AutoEntry>),
    Browsers(Box<crate::scan::browser::BrowserReport>),
    Hosts(Box<crate::scan::hosts::HostsState>),
    Defender(crate::scan::malware::DefenderStatus),
    History(Vec<HistoryItem>),
    Quarantine(Vec<QuarantineItem>),
    Updates(UpdateStatus),
    Blocklists(Vec<BlocklistInfo>),
    DiskUsage(u64),
}

#[derive(Clone, Debug, Default)]
pub struct BlocklistInfo {
    pub list: String,
    pub title: String,
    pub source: String,
    pub updated: String,
    pub count: i64,
    pub sha256: String,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub enum WorkerEvent {
    Progress(Progress),
    Finding(Finding),
    Log(String),
    ScanFinished(ScanOutcome),
    CleanFinished(CleanOutcome),
    UpdateFinished(UpdateOutcome),
    UninstallFinished(UninstallOutcome),
    ToolFinished(ToolOutcome),
    Data(Data),
    Toast { title: String, detail: String, error: bool },
    Error(String),
    Done,
}

#[derive(Clone, Default, Debug)]
pub struct CleanOutcome {
    pub title: String,
    pub fixed: usize,
    pub failed: usize,
    pub freed: u64,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    pub fixed_ids: Vec<String>,
}

#[derive(Clone, Default, Debug)]
pub struct UninstallOutcome {
    pub name: String,
    pub success: bool,
    pub message: String,
    pub leftovers: Vec<Finding>,
}

#[derive(Clone, Default, Debug)]
pub struct ToolOutcome {
    pub title: String,
    pub text: String,
    pub ok: bool,
}

#[derive(Clone, Default, Debug)]
pub struct UpdateOutcome {
    pub ok: bool,
    pub messages: Vec<String>,
    pub errors: Vec<String>,
    pub pup_version: String,
    pub pup_count: usize,
    pub domains: usize,
    pub bytes: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_date: String,
    pub size_kb: u64,
    pub location: String,
    pub uninstall: String,
    pub quiet_uninstall: String,
    pub hive: String,
    pub key: String,
    pub source: String,
    pub is_msix: bool,
    pub system_component: bool,
    pub update: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct QuarantineItem {
    pub id: String,
    pub original: String,
    pub stored: String,
    pub sha256: String,
    pub size: u64,
    pub kind: String,
    pub reason: String,
    pub created: String,
    pub restored: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct HistoryItem {
    pub id: i64,
    pub time: String,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct UpdateStatus {
    pub last_check: String,
    pub last_success: String,
    pub pup_version: String,
    pub pup_count: usize,
    pub domains: usize,
    pub domain_lists: usize,
    pub source: String,
    pub bytes: u64,
    pub integrity: String,
    pub error: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
pub enum Policy {
    Strict,
    #[default]
    Balanced,
    Cautious,
}

impl Policy {
    pub fn label(self) -> &'static str {
        match self {
            Policy::Strict => "Строгая",
            Policy::Balanced => "Сбалансированная",
            Policy::Cautious => "Максимально осторожная",
        }
    }

    pub fn threshold(self) -> u8 {
        match self {
            Policy::Strict => 35,
            Policy::Balanced => 55,
            Policy::Cautious => 75,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Policy::Strict => "Показывает больше потенциально нежелательных программ. Ничего не удаляется без подтверждения.",
            Policy::Balanced => "Рекомендуемый режим: известное рекламное ПО и явные следы, без ложных срабатываний.",
            Policy::Cautious => "Только подтверждённые записи базы с высокой уверенностью.",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
pub enum Theme {
    #[default]
    Dark,
    Light,
    System,
}

impl Theme {
    pub fn label(self) -> &'static str {
        match self {
            Theme::Dark => "Тёмная",
            Theme::Light => "Светлая",
            Theme::System => "Как в Windows",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
#[serde(default)]
pub struct BlocklistSelection {
    pub ads: bool,
    pub trackers: bool,
    pub phishing: bool,
    pub malware: bool,
    pub pup: bool,
    pub telemetry: bool,
}

impl BlocklistSelection {
    pub fn recommended() -> Self {
        Self {
            ads: true,
            trackers: true,
            phishing: true,
            malware: true,
            pup: true,
            telemetry: false,
        }
    }

    pub fn any(&self) -> bool {
        self.ads || self.trackers || self.phishing || self.malware || self.pup || self.telemetry
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    pub policy: Policy,
    pub auto_update: bool,
    pub update_on_start: bool,
    pub create_restore_point: bool,
    pub large_file_mb: u64,
    pub scan_threads: usize,
    pub exclusions: Vec<String>,
    pub blocklists: BlocklistSelection,
    pub virustotal_key: String,
    pub abusech_key: String,
    pub window_w: f32,
    pub window_h: f32,
    pub maximized: bool,
    pub last_scan: String,
    pub first_run: bool,
    pub confirm_destructive: bool,
    pub protect_hosts: bool,
    pub scan_max_files: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            policy: Policy::Balanced,
            auto_update: true,
            update_on_start: true,
            create_restore_point: false,
            large_file_mb: 500,
            scan_threads: 0,
            exclusions: Vec::new(),
            blocklists: BlocklistSelection::recommended(),
            virustotal_key: String::new(),
            abusech_key: String::new(),
            window_w: 1280.0,
            window_h: 820.0,
            maximized: false,
            last_scan: String::new(),
            first_run: true,
            confirm_destructive: true,
            protect_hosts: true,
            scan_max_files: 40000,
        }
    }
}

impl Settings {
    pub fn exclusions_normalized(&self) -> Vec<String> {
        self.exclusions
            .iter()
            .map(|s| s.trim().to_lowercase().replace('/', "\\"))
            .filter(|s| !s.is_empty())
            .collect()
    }
}

pub fn category_ru(status: &str) -> &'static str {
    match status {
        "ConfirmedMalware" => "Вредоносная программа",
        "ConfirmedAdware" => "Рекламное ПО",
        "ConfirmedPup" => "Нежелательная программа",
        "PotentialPup" => "Потенциально нежелательная",
        "Bloatware" => "Предустановленное ПО",
        "Optional" => "Дополнительное ПО",
        "Legitimate" => "Обычная программа",
        "Exclusion" => "Исключение",
        _ => "Нежелательное ПО",
    }
}

pub fn status_severity(status: &str) -> Severity {
    match status {
        "ConfirmedMalware" => Severity::Critical,
        "ConfirmedAdware" => Severity::High,
        "ConfirmedPup" => Severity::High,
        "PotentialPup" => Severity::Medium,
        "Bloatware" => Severity::Low,
        "Optional" => Severity::Info,
        _ => Severity::Info,
    }
}
