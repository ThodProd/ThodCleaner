pub mod autostart;
pub mod browser;
pub mod hosts;
pub mod junk;
pub mod malware;
pub mod pup_scan;
pub mod registry;
pub mod uninstall;

use crate::{
    model::{Finding, Module, Progress, ScanOutcome, Settings, WorkerEvent},
    paths::Paths,
    store,
    util,
};
use rusqlite::Connection;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::Sender,
};

pub struct Ctx<'a> {
    pub settings: &'a Settings,
    pub paths: &'a Paths,
    pub db: &'a Connection,
    pub cancel: &'a AtomicBool,
    pub tx: &'a Sender<WorkerEvent>,
    pub outcome: &'a mut ScanOutcome,
    pub module: Module,
}

impl<'a> Ctx<'a> {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn emit(&mut self, finding: Finding) {
        self.outcome.findings.push(finding.clone());
        let _ = self.tx.send(WorkerEvent::Finding(finding));
    }

    pub fn progress(&self, label: &str, current: &str, done: u64, total: u64) {
        let fraction = if total > 0 {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let _ = self.tx.send(WorkerEvent::Progress(Progress {
            module: self.module,
            label: label.into(),
            current: current.into(),
            done,
            total,
            fraction,
        }));
    }

    pub fn log(&self, text: impl Into<String>) {
        let _ = self.tx.send(WorkerEvent::Log(text.into()));
    }

    pub fn error(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.outcome.errors.contains(&text) {
            self.outcome.errors.push(text.clone());
            let _ = self.tx.send(WorkerEvent::Log(format!("Ошибка: {text}")));
        }
    }
}

pub fn run_scan(
    settings: Settings,
    paths: Paths,
    modules: Vec<Module>,
    cancel: &AtomicBool,
    tx: &Sender<WorkerEvent>,
) {
    let started = util::now_local();
    let mut outcome = ScanOutcome {
        started: util::now_human(),
        ..Default::default()
    };
    let conn = match store::open_db(&paths.db) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(WorkerEvent::Error(e));
            return;
        }
    };
    if let Err(e) = store::seed_pups(&conn) {
        let _ = tx.send(WorkerEvent::Log(format!("База программ: {e}")));
    }
    seed_hashes(&conn);

    let table: [(Module, fn(&mut Ctx) -> Result<(), String>); 8] = [
        (Module::Junk, junk::scan),
        (Module::Uninstall, uninstall::scan),
        (Module::Autostart, autostart::scan),
        (Module::Pup, pup_scan::scan),
        (Module::Browser, browser::scan),
        (Module::Registry, registry::scan),
        (Module::Hosts, hosts::scan),
        (Module::Malware, malware::scan),
    ];
    let selected: Vec<(Module, fn(&mut Ctx) -> Result<(), String>)> = table
        .iter()
        .filter(|(module, _)| modules.is_empty() || modules.contains(module))
        .copied()
        .collect();
    let total = selected.len().max(1) as u64;

    for (index, (module, func)) in selected.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let _ = tx.send(WorkerEvent::Progress(Progress {
            module: *module,
            label: module.label().into(),
            current: String::new(),
            done: index as u64,
            total,
            fraction: index as f32 / total as f32,
        }));
        let mut ctx = Ctx {
            settings: &settings,
            paths: &paths,
            db: &conn,
            cancel,
            tx,
            outcome: &mut outcome,
            module: *module,
        };
        if let Err(e) = func(&mut ctx) {
            ctx.error(format!("{}: {e}", module.label()));
        }
    }

    outcome.finished = util::now_human();
    outcome.duration_ms = (util::now_local() - started).num_milliseconds().max(0) as u64;
    if !cancel.load(Ordering::Relaxed) && !selected.is_empty() {
        let _ = store::add_scan(&conn, &outcome);
        let _ = store::add_history(
            &conn,
            "scan",
            "Проверка компьютера",
            &format!(
                "Найдено {} объектов, можно освободить {}",
                outcome.findings.len(),
                util::format_bytes(outcome.reclaimable())
            ),
            true,
        );
    }
    let _ = tx.send(WorkerEvent::ScanFinished(outcome));
}

pub fn seed_hashes(conn: &Connection) {
    // EICAR — официальный безопасный тестовый образец.
    let _ = store::add_hash(
        conn,
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "EICAR-Test-File",
        "Официальный тестовый образец EICAR",
    );
}
