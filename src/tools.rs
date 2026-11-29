use crate::{
    model::{Settings, ToolOutcome},
    paths::Paths,
    store, util,
};
use std::{
    path::PathBuf,
    sync::atomic::AtomicBool,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    DefenderQuickScan,
    DefenderUpdate,
    RestorePoint,
    FlushDns,
    SfcVerify,
    DismCheck,
    CheckDisk,
    WinsockReset,
    SystemInfo,
    EicarTest,
    CleanCache,
    DiskUsage,
    WindowsUpdateStatus,
}

impl Tool {
    pub const ALL: [Tool; 13] = [
        Tool::DefenderQuickScan,
        Tool::DefenderUpdate,
        Tool::RestorePoint,
        Tool::FlushDns,
        Tool::SfcVerify,
        Tool::DismCheck,
        Tool::CheckDisk,
        Tool::WinsockReset,
        Tool::SystemInfo,
        Tool::EicarTest,
        Tool::CleanCache,
        Tool::DiskUsage,
        Tool::WindowsUpdateStatus,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tool::DefenderQuickScan => "Быстрая проверка Defender",
            Tool::DefenderUpdate => "Обновить подписи Defender",
            Tool::RestorePoint => "Создать точку восстановления",
            Tool::FlushDns => "Сбросить кэш DNS",
            Tool::SfcVerify => "Проверить системные файлы (SFC)",
            Tool::DismCheck => "Проверить образ Windows (DISM)",
            Tool::CheckDisk => "Проверить диск (chkdsk)",
            Tool::WinsockReset => "Сбросить сетевой стек",
            Tool::SystemInfo => "Сведения о системе",
            Tool::EicarTest => "Проверить обнаружение (EICAR)",
            Tool::CleanCache => "Очистить кэш ThodCleaner",
            Tool::DiskUsage => "Занятое место на дисках",
            Tool::WindowsUpdateStatus => "Состояние Центра обновления",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Tool::DefenderQuickScan => "Запускает штатную быструю проверку Microsoft Defender.",
            Tool::DefenderUpdate => "Загружает актуальные подписи через Windows Update.",
            Tool::RestorePoint => "Создаёт точку восстановления системы перед изменениями.",
            Tool::FlushDns => "Очищает локальный кэш DNS без изменения настроек.",
            Tool::SfcVerify => "Проверяет целостность системных файлов без изменения.",
            Tool::DismCheck => "Проверяет состояние образа Windows, ничего не меняя.",
            Tool::CheckDisk => "Онлайн-сканирование диска C: без исправлений.",
            Tool::WinsockReset => "Сбрасывает сетевые параметры Winsock. Нужна перезагрузка.",
            Tool::SystemInfo => "Показывает версию Windows, процессор, память и диски.",
            Tool::EicarTest => "Создаёт безопасный тестовый файл EICAR и проверяет обнаружение по хешу.",
            Tool::CleanCache => "Удаляет загруженные списки и временные файлы ThodCleaner.",
            Tool::DiskUsage => "Считает свободное и занятое место на локальных дисках.",
            Tool::WindowsUpdateStatus => "Показывает состояние службы обновления и последние установки.",
        }
    }

    pub fn needs_admin(self) -> bool {
        matches!(
            self,
            Tool::DefenderQuickScan
                | Tool::DefenderUpdate
                | Tool::RestorePoint
                | Tool::SfcVerify
                | Tool::DismCheck
                | Tool::CheckDisk
                | Tool::WinsockReset
                | Tool::WindowsUpdateStatus
        )
    }

    pub fn dangerous(self) -> bool {
        matches!(self, Tool::WinsockReset)
    }
}

pub fn run(tool: Tool, paths: &Paths, _settings: &Settings) -> ToolOutcome {
    let mut outcome = ToolOutcome {
        title: tool.title().into(),
        ..Default::default()
    };
    let result = match tool {
        Tool::DefenderQuickScan => powershell_long(
            "Start-MpScan -ScanType QuickScan -ErrorAction Stop; 'Проверка завершена'",
            Duration::from_secs(3600),
        ),
        Tool::DefenderUpdate => powershell_long(
            "Update-MpSignature -ErrorAction Stop; (Get-MpComputerStatus).AntivirusSignatureVersion",
            Duration::from_secs(600),
        ),
        Tool::RestorePoint => util::create_restore_point("ThodCleaner"),
        Tool::FlushDns => {
            util::flush_dns();
            Ok("Кэш DNS очищен.".into())
        }
        Tool::SfcVerify => command(
            "sfc.exe",
            &["/verifyonly".into()],
            Duration::from_secs(3600),
        ),
        Tool::DismCheck => command(
            "DISM.exe",
            &[
                "/Online".into(),
                "/Cleanup-Image".into(),
                "/CheckHealth".into(),
            ],
            Duration::from_secs(1800),
        ),
        Tool::CheckDisk => command(
            "chkdsk.exe",
            &["C:".into(), "/scan".into()],
            Duration::from_secs(3600),
        ),
        Tool::WinsockReset => command(
            "netsh.exe",
            &["winsock".into(), "reset".into()],
            Duration::from_secs(120),
        ),
        Tool::SystemInfo => system_info(),
        Tool::EicarTest => eicar(paths),
        Tool::CleanCache => clean_cache(paths),
        Tool::DiskUsage => disk_usage(),
        Tool::WindowsUpdateStatus => windows_update(),
    };
    match result {
        Ok(text) => {
            outcome.ok = true;
            outcome.text = text;
        }
        Err(error) => {
            outcome.ok = false;
            outcome.text = error;
        }
    }
    outcome
}

fn command(exe: &str, args: &[String], timeout: Duration) -> Result<String, String> {
    let out = util::run_command(exe, args, timeout)?;
    let mut text = String::new();
    if !out.stdout.trim().is_empty() {
        text.push_str(out.stdout.trim());
    }
    if !out.stderr.trim().is_empty() {
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(out.stderr.trim());
    }
    if out.timed_out {
        return Err(format!(
            "Команда не завершилась за {} с.{}",
            timeout.as_secs(),
            if text.is_empty() {
                String::new()
            } else {
                format!("\n\n{text}")
            }
        ));
    }
    if out.code.unwrap_or(1) != 0 {
        return Err(if text.is_empty() {
            format!("{exe} завершился с кодом {}", out.code.unwrap_or(-1))
        } else {
            text
        });
    }
    Ok(if text.is_empty() {
        "Готово.".into()
    } else {
        text
    })
}

fn powershell_long(script: &str, timeout: Duration) -> Result<String, String> {
    let out = util::powershell(script, timeout)?;
    let mut text = String::new();
    if !out.stdout.trim().is_empty() {
        text.push_str(out.stdout.trim());
    }
    if !out.stderr.trim().is_empty() {
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(out.stderr.trim());
    }
    if out.timed_out {
        return Err("Операция не завершилась вовремя.".into());
    }
    if out.code.unwrap_or(1) != 0 {
        return Err(if text.is_empty() {
            "PowerShell завершился с ошибкой.".into()
        } else {
            text
        });
    }
    Ok(text)
}

fn system_info() -> Result<String, String> {
    let script = r#"
$os=Get-CimInstance Win32_OperatingSystem;
$cs=Get-CimInstance Win32_ComputerSystem;
$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
$bios=Get-CimInstance Win32_BIOS;
[pscustomobject]@{
  OS=$os.Caption; Version=$os.Version; Build=$os.BuildNumber; Arch=$os.OSArchitecture;
  Installed=$os.InstallDate; LastBoot=$os.LastBootUpTime;
  Manufacturer=$cs.Manufacturer; Model=$cs.Model;
  Cpu=$cpu.Name; Cores=$cpu.NumberOfCores; Threads=$cpu.NumberOfLogicalProcessors;
  Ram=[math]::Round($cs.TotalPhysicalMemory/1GB,1);
  Bios=$bios.SMBIOSBIOSVersion;
  User=$env:USERNAME; Admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} | ConvertTo-Json -Compress
"#;
    let value = util::powershell_json(script, Duration::from_secs(60))?;
    let get = |key: &str| {
        value
            .get(key)
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default()
    };
    let mut text = String::new();
    for (label, key) in [
        ("Система", "OS"),
        ("Версия", "Version"),
        ("Сборка", "Build"),
        ("Архитектура", "Arch"),
        ("Производитель", "Manufacturer"),
        ("Модель", "Model"),
        ("Процессор", "Cpu"),
        ("Ядра / потоки", "Cores"),
        ("Память, ГБ", "Ram"),
        ("BIOS", "Bios"),
        ("Пользователь", "User"),
        ("Права администратора", "Admin"),
        ("Установлена", "Installed"),
        ("Последняя загрузка", "LastBoot"),
    ] {
        let value = get(key);
        if !value.is_empty() && value != "null" {
            text.push_str(&format!("{label}: {value}\n"));
        }
    }
    if text.is_empty() {
        return Err("Не удалось получить сведения о системе.".into());
    }
    Ok(text)
}

fn eicar(paths: &Paths) -> Result<String, String> {
    const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let file = paths.temp.join("thodcleaner-eicar-test.com");
    std::fs::write(&file, EICAR.as_bytes())
        .map_err(|e| format!("Не удалось создать тестовый файл: {e}"))?;
    let hash = util::sha256_bytes(EICAR.as_bytes());
    let conn = store::open_db(&paths.db)?;
    let known = store::lookup_hash(&conn, &hash);
    let exists = file.exists();
    let _ = std::fs::remove_file(&file);
    let mut text = String::new();
    text.push_str(&format!("Тестовый файл: {}\n", file.display()));
    text.push_str(&format!("SHA-256: {hash}\n"));
    text.push_str(&format!(
        "Обнаружение по локальной базе: {}\n",
        if known.is_some() { "да" } else { "нет" }
    ));
    if !exists {
        text.push_str(
            "Файл был удалён защитой Windows до проверки — это подтверждает работу антивируса.\n",
        );
    }
    if known.is_some() {
        text.push_str("Модуль проверки хешей работает корректно.");
        Ok(text)
    } else {
        Err(format!(
            "{text}Запись EICAR отсутствует в базе. Обновите базы."
        ))
    }
}

fn clean_cache(paths: &Paths) -> Result<String, String> {
    let mut removed = 0u64;
    let mut freed = 0u64;
    for dir in [&paths.downloads, &paths.temp] {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let size = if path.is_dir() {
                util::dir_size(&path, &AtomicBool::new(false)).0
            } else {
                util::file_size(&path)
            };
            let result = if path.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            if result.is_ok() {
                removed += 1;
                freed += size;
            }
        }
    }
    Ok(format!(
        "Удалено объектов: {removed}, освобождено {}",
        util::format_bytes(freed)
    ))
}

fn disk_usage() -> Result<String, String> {
    let script = "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [pscustomobject]@{Drive=$_.DeviceID;Label=$_.VolumeName;Total=$_.Size;Free=$_.FreeSpace;Format=$_.FileSystem} } | ConvertTo-Json -Compress";
    let value = util::powershell_json(script, Duration::from_secs(40))?;
    let items = match value {
        serde_json::Value::Array(v) => v,
        serde_json::Value::Object(_) => vec![value],
        _ => return Err("Не удалось прочитать данные дисков.".into()),
    };
    let mut text = String::new();
    for item in items {
        let drive = item.get("Drive").and_then(|v| v.as_str()).unwrap_or("?");
        let label = item.get("Label").and_then(|v| v.as_str()).unwrap_or("");
        let total = item.get("Total").and_then(|v| v.as_u64()).unwrap_or(0);
        let free = item.get("Free").and_then(|v| v.as_u64()).unwrap_or(0);
        let used = total.saturating_sub(free);
        let percent = if total > 0 {
            used as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        text.push_str(&format!(
            "{drive} {label}\n  Всего: {}, свободно: {}, занято: {} ({percent:.0}%)\n",
            util::format_bytes(total),
            util::format_bytes(free),
            util::format_bytes(used)
        ));
    }
    if text.is_empty() {
        return Err("Локальные диски не найдены.".into());
    }
    Ok(text)
}

fn windows_update() -> Result<String, String> {
    let script = r#"
$svc=Get-Service wuauserv -ErrorAction SilentlyContinue;
$last=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,Description,InstalledOn;
[pscustomobject]@{
  Service=if($svc){$svc.Status.ToString()}else{'не найдена'};
  StartType=if($svc){(Get-CimInstance Win32_Service -Filter "Name='wuauserv'").StartMode}else{''};
  Last=@($last);
} | ConvertTo-Json -Depth 4 -Compress
"#;
    let value = util::powershell_json(script, Duration::from_secs(90))?;
    let service = value
        .get("Service")
        .and_then(|v| v.as_str())
        .unwrap_or("неизвестно");
    let start = value
        .get("StartType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut text = format!("Служба Windows Update: {service} ({start})\n");
    if let Some(items) = value.get("Last").and_then(|v| v.as_array()) {
        text.push_str("\nПоследние обновления:\n");
        for item in items {
            let id = item.get("HotFixID").and_then(|v| v.as_str()).unwrap_or("");
            let desc = item
                .get("Description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let date = item
                .get("InstalledOn")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            text.push_str(&format!("  {id} · {desc} · {date}\n"));
        }
    }
    Ok(text)
}

pub fn data_dir_size(paths: &Paths) -> u64 {
    util::dir_size(&paths.data, &AtomicBool::new(false)).0
}

pub fn quarantine_size(paths: &Paths) -> u64 {
    util::dir_size(&paths.quarantine, &AtomicBool::new(false)).0
}

pub fn reports_list(paths: &Paths) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(&paths.reports) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files.reverse();
    files
}
