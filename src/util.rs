use crate::paths;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    ffi::c_void,
    io::Read,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
        UI::{
            Shell::{IsUserAnAdmin, SHEmptyRecycleBinW, ShellExecuteW},
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    core::{HSTRING, PCWSTR},
};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

pub fn shell_execute(verb: &str, file: &str, args: Option<&str>) -> Result<(), String> {
    let verb = HSTRING::from(verb);
    let file = HSTRING::from(file);
    let params = args.map(HSTRING::from);
    let r = unsafe {
        ShellExecuteW(
            None,
            &verb,
            &file,
            params
                .as_ref()
                .map(|p| p.as_ptr())
                .map(PCWSTR)
                .unwrap_or(PCWSTR::null()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if r.0 as isize <= 32 {
        Err(format!(
            "Windows не смогла выполнить действие (код {}).",
            r.0 as isize
        ))
    } else {
        Ok(())
    }
}

pub fn open_path(path: &Path) -> Result<(), String> {
    shell_execute("open", &path.to_string_lossy(), None)
}

pub fn open_folder(path: &Path) -> Result<(), String> {
    let arg = format!("/select,\"{}\"", path.to_string_lossy());
    shell_execute("open", "explorer.exe", Some(&arg))
}

pub fn open_url(url: &str) -> Result<(), String> {
    shell_execute("open", url, None)
}

pub fn elevate_self(data_dir: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = format!(
        "--elevated --thodhub-data \"{}\"",
        data_dir.display()
    );
    shell_execute("runas", &exe.to_string_lossy(), Some(&args))
}

#[derive(Clone, Debug, Default)]
pub struct CmdOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

pub fn run_command(exe: &str, args: &[String], timeout: Duration) -> Result<CmdOutput, String> {
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Не удалось запустить {exe}: {e}"))?;

    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = out.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = err.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() > timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
    Ok(CmdOutput {
        code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        timed_out,
    })
}

pub fn powershell(script: &str, timeout: Duration) -> Result<CmdOutput, String> {
    let wrapped = format!(
        "$ErrorActionPreference='Stop';\
         [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);\
         $OutputEncoding=[System.Text.UTF8Encoding]::new($false);\
         $ProgressPreference='SilentlyContinue';\
         {script}"
    );
    run_command(
        "powershell.exe",
        &[
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            wrapped,
        ],
        timeout,
    )
}

pub fn powershell_json(script: &str, timeout: Duration) -> Result<serde_json::Value, String> {
    let out = powershell(script, timeout)?;
    if out.timed_out {
        return Err("PowerShell не ответил вовремя.".into());
    }
    if out.code.unwrap_or(1) != 0 {
        let msg = out.stderr.trim();
        return Err(if msg.is_empty() {
            "PowerShell завершился с ошибкой.".into()
        } else {
            msg.lines().take(4).collect::<Vec<_>>().join(" ")
        });
    }
    let text = out.stdout.trim().trim_start_matches('\u{feff}');
    if text.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(text).map_err(|e| format!("Некорректный ответ PowerShell: {e}"))
}

pub fn ps_single(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub fn ps_base64_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    let json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    Ok(base64::engine::general_purpose::STANDARD.encode(json.as_bytes()))
}

pub fn dpapi_protect(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Ok(String::new());
    }
    let data = text.as_bytes();
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| format!("Windows не смогла защитить секрет: {e}"))?;
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut c_void)));
        Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
    }
}

pub fn dpapi_unprotect(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Ok(String::new());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|e| format!("Повреждённый секрет: {e}"))?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| format!("Windows не смогла прочитать секрет: {e}"))?;
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut c_void)));
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }
}

pub fn sha256_file(path: &Path, cancel: &AtomicBool) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Отменено".into());
        }
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub fn dir_size(path: &Path, cancel: &AtomicBool) -> (u64, u64) {
    let mut size = 0u64;
    let mut files = 0u64;
    if !path.exists() {
        return (0, 0);
    }
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if entry.file_type().is_file() {
            size += entry.metadata().map(|m| m.len()).unwrap_or(0);
            files += 1;
        }
    }
    (size, files)
}

pub fn read_text(path: &Path) -> String {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("dat")
    ));
    std::fs::write(&tmp, data).map_err(|e| format!("Не удалось записать {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("Не удалось сохранить {}: {e}", path.display()))
}

pub fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_atomic(path, &data)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} Б")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn now_local() -> chrono::DateTime<chrono::Local> {
    chrono::Local::now()
}

pub fn now_human() -> String {
    now_local().format("%d.%m.%Y %H:%M").to_string()
}

pub fn now_iso() -> String {
    now_local().to_rfc3339()
}

pub fn normalize_name(name: &str) -> String {
    let mut s = name.to_lowercase();
    for junk in [
        "(x64)",
        "(x86)",
        "(64-bit)",
        "(32-bit)",
        "64-bit",
        "32-bit",
        "x64",
        "x86",
        "version",
        "ver.",
        "ltd.",
        "ltd",
        "llc",
        "inc.",
        "inc",
        "gmbh",
        "corp.",
        "corporation",
        "software",
        "technologies",
        "technology",
        "company",
        "limited",
        "®",
        "™",
        "©",
    ] {
        s = s.replace(junk, " ");
    }
    s.chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn contains_name(haystack: &str, needle: &str) -> bool {
    let h = normalize_name(haystack);
    let n = normalize_name(needle);
    !n.is_empty() && (h == n || h.contains(&n))
}

pub fn is_executable_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "exe" | "dll" | "sys" | "scr" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "jse" | "wsf" | "msi"
    )
}

pub fn is_user_writable(path: &Path) -> bool {
    let text = path.to_string_lossy().to_lowercase();
    let roots = [
        paths::local_appdata(),
        paths::roaming_appdata(),
        paths::program_data(),
        paths::user_profile(),
        paths::windows_dir().join("Temp"),
    ];
    roots
        .iter()
        .any(|r| !r.as_os_str().is_empty() && text.starts_with(&r.to_string_lossy().to_lowercase()))
}

pub fn is_system_location(path: &Path) -> bool {
    let text = path.to_string_lossy().to_lowercase();
    let roots = [
        paths::windows_dir(),
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\Program Files (x86)"),
    ];
    roots
        .iter()
        .any(|r| text.starts_with(&r.to_string_lossy().to_lowercase()))
}

pub fn parse_uninstall_command(command: &str) -> Option<(String, Vec<String>, bool)> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    let mut exe;
    let mut rest;
    if let Some(stripped) = command.strip_prefix('"') {
        let end = stripped.find('"')?;
        exe = stripped[..end].to_string();
        rest = stripped[end + 1..].trim().to_string();
    } else if let Some(pos) = command.to_lowercase().find(".exe") {
        exe = command[..pos + 4].to_string();
        rest = command[pos + 4..].trim().to_string();
    } else {
        let mut parts = command.splitn(2, char::is_whitespace);
        exe = parts.next()?.to_string();
        rest = parts.next().unwrap_or("").trim().to_string();
    }
    if exe.is_empty() {
        return None;
    }
    let lower = exe.to_lowercase();
    let is_msi = lower.ends_with("msiexec.exe") || lower.ends_with("msiexec");
    if !exe.contains('\\') && !exe.contains('/') && !is_msi {
        // Имя без пути: ищем в System32 и PATH.
        if let Ok(found) = which(&exe) {
            exe = found.to_string_lossy().into_owned();
        }
    }
    let args = split_args(&rest);
    Some((exe, args, is_msi))
}

pub fn split_args(rest: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = false;
    for ch in rest.chars() {
        match ch {
            '"' => quote = !quote,
            c if c.is_whitespace() && !quote => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

pub fn which(exe: &str) -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let system = paths::windows_dir().join("System32").join(exe);
    if system.is_file() {
        return Ok(system);
    }
    Err(format!("{exe} не найден"))
}

#[derive(Clone, Debug, Default)]
pub struct SignatureInfo {
    pub status: String,
    pub subject: String,
}

pub fn signatures(paths: &[PathBuf]) -> HashMap<String, SignatureInfo> {
    let mut map = HashMap::new();
    if paths.is_empty() {
        return map;
    }
    let subset: Vec<String> = paths
        .iter()
        .take(400)
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let Ok(encoded) = ps_base64_json(&subset) else {
        return map;
    };
    let script = format!(
        "$json=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'));\
         $paths=ConvertFrom-Json $json;\
         $out=foreach($p in $paths){{\
           if(Test-Path -LiteralPath $p){{\
             try{{\
               $s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop;\
               [pscustomobject]@{{path=$p;status=$s.Status.ToString();subject=if($s.SignerCertificate){{$s.SignerCertificate.Subject}}else{{''}}}}\
             }}catch{{ [pscustomobject]@{{path=$p;status='Error';subject=''}} }}\
           }}\
         }};\
         if($out){{ $out | ConvertTo-Json -Depth 3 -Compress }}"
    );
    let Ok(value) = powershell_json(&script, Duration::from_secs(90)) else {
        return map;
    };
    let items = match value {
        serde_json::Value::Array(v) => v,
        serde_json::Value::Object(_) => vec![value],
        _ => Vec::new(),
    };
    for item in items {
        let p = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let subject = item.get("subject").and_then(|v| v.as_str()).unwrap_or("");
        map.insert(
            p.to_lowercase(),
            SignatureInfo {
                status: status.into(),
                subject: subject.into(),
            },
        );
    }
    map
}

pub fn flush_dns() {
    let _ = run_command(
        "ipconfig.exe",
        &["/flushdns".to_string()],
        Duration::from_secs(20),
    );
}

pub fn empty_recycle_bin() -> Result<(), String> {
    unsafe {
        SHEmptyRecycleBinW(None, PCWSTR::null(), 0)
            .map_err(|e| format!("Не удалось очистить корзину: {e}"))
    }
}

pub fn create_restore_point(description: &str) -> Result<String, String> {
    let script = format!(
        "Checkpoint-Computer -Description {} -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; 'Готово'",
        ps_single(description)
    );
    let out = powershell(&script, Duration::from_secs(180))?;
    if out.code.unwrap_or(1) == 0 {
        Ok(out.stdout.trim().to_string())
    } else {
        Err(out.stderr.trim().lines().take(3).collect::<Vec<_>>().join(" "))
    }
}

pub fn reg_export(key: &str, file: &Path) -> Result<(), String> {
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let out = run_command(
        "reg.exe",
        &[
            "export".into(),
            key.into(),
            file.to_string_lossy().into_owned(),
            "/y".into(),
        ],
        Duration::from_secs(30),
    )?;
    if out.code.unwrap_or(1) == 0 {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

pub fn reg_delete_value(key: &str, name: &str) -> Result<(), String> {
    let out = run_command(
        "reg.exe",
        &[
            "delete".into(),
            key.into(),
            "/v".into(),
            name.into(),
            "/f".into(),
        ],
        Duration::from_secs(20),
    )?;
    if out.code.unwrap_or(1) == 0 {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

pub fn reg_delete_key(key: &str) -> Result<(), String> {
    let out = run_command(
        "reg.exe",
        &["delete".into(), key.into(), "/f".into()],
        Duration::from_secs(20),
    )?;
    if out.code.unwrap_or(1) == 0 {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

pub fn is_critical_domain(domain: &str) -> bool {
    let d = domain.trim_start_matches("*.").trim_start_matches("www.").to_lowercase();
    const CRITICAL: &[&str] = &[
        "microsoft.com",
        "windows.com",
        "windowsupdate.com",
        "update.microsoft.com",
        "delivery.mp.microsoft.com",
        "definitionupdates.microsoft.com",
        "smartscreen.microsoft.com",
        "msftconnecttest.com",
        "msftncsi.com",
        "live.com",
        "office.com",
        "office365.com",
        "azure.com",
        "github.com",
        "githubusercontent.com",
        "google.com",
        "gstatic.com",
        "yandex.ru",
        "yandex.net",
        "mail.ru",
        "vk.com",
        "apple.com",
        "icloud.com",
        "mozilla.org",
        "firefox.com",
        "opera.com",
        "brave.com",
        "cloudflare.com",
        "akamai.net",
        "digicert.com",
        "letsencrypt.org",
        "verisign.com",
        "sectigo.com",
        "kaspersky.com",
        "kaspersky-labs.com",
        "avast.com",
        "avg.com",
        "eset.com",
        "drweb.com",
        "malwarebytes.com",
        "bitdefender.com",
        "norton.com",
        "symantec.com",
        "mcafee.com",
        "trendmicro.com",
        "sophos.com",
        "clamav.net",
        "abuse.ch",
        "virustotal.com",
        "windows.net",
        "msedge.net",
        "skype.com",
        "teams.microsoft.com",
    ];
    CRITICAL.iter().any(|c| d == *c || d.ends_with(&format!(".{c}")))
}

pub fn valid_domain(domain: &str) -> bool {
    let d = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    if d.is_empty() || d.len() > 253 || d.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if !d.contains('.') || d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub fn path_age_hours(path: &Path) -> f64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs_f64() / 3600.0)
        .unwrap_or(0.0)
}

pub fn friendly_error(err: impl std::fmt::Display) -> String {
    let text = err.to_string();
    let lower = text.to_lowercase();
    if lower.contains("access is denied") || lower.contains("отказано в доступе") {
        "Нет прав доступа. Запустите программу от имени администратора.".into()
    } else if lower.contains("not found") || lower.contains("не найден") {
        "Объект не найден. Возможно, он уже удалён.".into()
    } else {
        text
    }
}
