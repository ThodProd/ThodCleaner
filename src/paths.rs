use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Paths {
    pub data: PathBuf,
    pub quarantine: PathBuf,
    pub backups: PathBuf,
    pub registry_backups: PathBuf,
    pub hosts_backups: PathBuf,
    pub startup_backups: PathBuf,
    pub cache: PathBuf,
    pub downloads: PathBuf,
    pub logs: PathBuf,
    pub reports: PathBuf,
    pub temp: PathBuf,
    pub tools: PathBuf,
    pub db: PathBuf,
    pub settings: PathBuf,
    pub log_file: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self, String> {
        let args: Vec<String> = std::env::args().collect();
        let mut explicit: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            if (args[i] == "--data-dir" || args[i] == "--thodhub-data") && i + 1 < args.len() {
                explicit = Some(PathBuf::from(&args[i + 1]));
                i += 2;
                continue;
            }
            i += 1;
        }
        let data = explicit
            .or_else(|| std::env::var_os("THODHUB_DATA_DIR").map(PathBuf::from))
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(|p| PathBuf::from(p).join("ThodHUB").join("Data").join("thodcleaner"))
            })
            .ok_or_else(|| "Не удалось определить папку данных (LOCALAPPDATA)".to_string())?;

        let p = Self {
            quarantine: data.join("quarantine"),
            backups: data.join("backups"),
            registry_backups: data.join("backups").join("registry"),
            hosts_backups: data.join("backups").join("hosts"),
            startup_backups: data.join("backups").join("startup"),
            cache: data.join("cache"),
            downloads: data.join("cache").join("downloads"),
            logs: data.join("logs"),
            reports: data.join("reports"),
            temp: data.join("cache").join("tmp"),
            tools: data.join("tools"),
            db: data.join("thodcleaner.db"),
            settings: data.join("settings.json"),
            log_file: data.join("logs").join("thodcleaner.log"),
            data,
        };
        for dir in [
            &p.data,
            &p.quarantine,
            &p.backups,
            &p.registry_backups,
            &p.hosts_backups,
            &p.startup_backups,
            &p.cache,
            &p.downloads,
            &p.logs,
            &p.reports,
            &p.temp,
            &p.tools,
        ] {
            std::fs::create_dir_all(dir).map_err(|e| format!("Не удалось создать {}: {e}", dir.display()))?;
        }
        Ok(p)
    }
}

pub fn hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("drivers").join("etc").join("hosts")
}

pub fn expand(value: &str) -> PathBuf {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 1..].find('%') {
            let name = &rest[start + 1..start + 1 + end];
            if let Some(v) = std::env::var_os(name) {
                out.push_str(&v.to_string_lossy());
            } else {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
            rest = &rest[start + 2 + end..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    PathBuf::from(out)
}

pub fn local_appdata() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_default()
}

pub fn roaming_appdata() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_default()
}

pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub fn user_profile() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default()
}

pub fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

pub fn same_or_inside(path: &Path, root: &Path) -> bool {
    let Ok(path) = path.canonicalize() else {
        return false;
    };
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    path == root || path.starts_with(&root)
}
