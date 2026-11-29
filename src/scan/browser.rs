use super::Ctx;
use crate::{
    model::{ActionKind, Finding, Module, Settings, Severity},
    paths, util,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
};

#[derive(Clone, Debug, Default)]
pub struct ExtensionInfo {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub path: String,
    pub permissions: Vec<String>,
    pub risk: Severity,
    pub reason: String,
    pub enabled: bool,
    pub from_store: bool,
}

#[derive(Clone, Debug, Default)]
pub struct BrowserInfo {
    pub name: String,
    pub exe: String,
    pub user_data: String,
    pub installed: bool,
    pub extensions: Vec<ExtensionInfo>,
    pub policies: Vec<(String, String)>,
    pub homepage: String,
    pub search: String,
    pub profile_count: usize,
}

#[derive(Clone, Debug, Default)]
pub struct BrowserReport {
    pub browsers: Vec<BrowserInfo>,
    pub findings: Vec<Finding>,
}

struct Chromium {
    name: &'static str,
    exe: Vec<PathBuf>,
    data: PathBuf,
    policy_keys: Vec<&'static str>,
}

pub fn inspect(settings: &Settings) -> BrowserReport {
    let local = paths::local_appdata();
    let roaming = paths::roaming_appdata();
    let pf = PathBuf::from(r"C:\Program Files");
    let pf86 = PathBuf::from(r"C:\Program Files (x86)");
    let chromium = vec![
        Chromium {
            name: "Google Chrome",
            exe: vec![
                pf.join(r"Google\Chrome\Application\chrome.exe"),
                pf86.join(r"Google\Chrome\Application\chrome.exe"),
                local.join(r"Google\Chrome\Application\chrome.exe"),
            ],
            data: local.join(r"Google\Chrome\User Data"),
            policy_keys: vec![r"SOFTWARE\Policies\Google\Chrome"],
        },
        Chromium {
            name: "Microsoft Edge",
            exe: vec![
                pf86.join(r"Microsoft\Edge\Application\msedge.exe"),
                pf.join(r"Microsoft\Edge\Application\msedge.exe"),
            ],
            data: local.join(r"Microsoft\Edge\User Data"),
            policy_keys: vec![r"SOFTWARE\Policies\Microsoft\Edge"],
        },
        Chromium {
            name: "Brave",
            exe: vec![
                pf.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                local.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ],
            data: local.join(r"BraveSoftware\Brave-Browser\User Data"),
            policy_keys: vec![r"SOFTWARE\Policies\BraveSoftware\Brave"],
        },
        Chromium {
            name: "Opera",
            exe: vec![
                local.join(r"Programs\Opera\opera.exe"),
                pf.join(r"Opera\opera.exe"),
                pf86.join(r"Opera\opera.exe"),
            ],
            data: roaming.join(r"Opera Software\Opera Stable"),
            policy_keys: vec![r"SOFTWARE\Policies\Opera Software\Opera"],
        },
        Chromium {
            name: "Яндекс.Браузер",
            exe: vec![
                local.join(r"Yandex\YandexBrowser\Application\browser.exe"),
                pf.join(r"Yandex\YandexBrowser\Application\browser.exe"),
            ],
            data: local.join(r"Yandex\YandexBrowser\User Data"),
            policy_keys: vec![r"SOFTWARE\Policies\YandexBrowser"],
        },
        Chromium {
            name: "Vivaldi",
            exe: vec![
                local.join(r"Vivaldi\Application\vivaldi.exe"),
                pf.join(r"Vivaldi\Application\vivaldi.exe"),
            ],
            data: local.join(r"Vivaldi\User Data"),
            policy_keys: vec![r"SOFTWARE\Policies\Vivaldi"],
        },
    ];

    let mut report = BrowserReport::default();
    let exclusions = settings.exclusions_normalized();
    for browser in chromium {
        let exe = browser
            .exe
            .iter()
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if exe.is_empty() && !browser.data.exists() {
            continue;
        }
        let mut info = BrowserInfo {
            name: browser.name.into(),
            exe,
            user_data: browser.data.to_string_lossy().into_owned(),
            installed: true,
            ..Default::default()
        };
        if browser.data.exists() {
            scan_chromium(&browser.data, browser.name, &mut info, &mut report.findings);
        }
        for key in browser.policy_keys {
            scan_policies(key, browser.name, &mut info, &mut report.findings);
        }
        if !info.homepage.is_empty() {
            if let Some(f) = homepage_finding(browser.name, &info.homepage, &info.exe) {
                report.findings.push(f);
            }
        }
        if !info.search.is_empty() {
            if let Some(f) = search_finding(browser.name, &info.search) {
                report.findings.push(f);
            }
        }
        report.browsers.push(info);
    }

    scan_firefox(roaming, pf, &mut report);
    scan_shortcuts(&mut report.findings);
    report.findings.retain(|f| {
        let hay = format!("{} {}", f.object, f.title).to_lowercase();
        !exclusions.iter().any(|x| !x.is_empty() && hay.contains(x))
    });
    report
}

fn scan_chromium(data: &Path, name: &str, info: &mut BrowserInfo, findings: &mut Vec<Finding>) {
    let profiles = chromium_profiles(data);
    info.profile_count = profiles.len();
    for profile in profiles {
        let prefs = profile.join("Preferences");
        let secure = profile.join("Secure Preferences");
        let mut value = read_json(&prefs);
        if value.is_none() {
            value = read_json(&secure);
        }
        let Some(prefs) = value else {
            continue;
        };
        if info.homepage.is_empty() {
            info.homepage = prefs
                .get("homepage")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        }
        if info.search.is_empty() {
            info.search = prefs
                .pointer("/default_search_provider_data/template_url_data/short_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        }
        scan_notifications(name, &prefs, findings);
        if let Some(settings) = prefs.pointer("/extensions/settings").and_then(|v| v.as_object()) {
            for (id, ext) in settings {
                let manifest = ext.get("manifest").cloned().unwrap_or(Value::Null);
                let ext_name = manifest
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(id)
                    .to_string();
                let version = manifest
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let from_store = ext
                    .get("from_webstore")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let update_url = manifest
                    .get("update_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let location = ext
                    .get("location")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1);
                let state = ext.get("state").and_then(|v| v.as_u64()).unwrap_or(1);
                let enabled = state == 1;
                let ext_path = ext
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| {
                        find_extension_dir(&profile, id)
                            .map(|p| p.to_string_lossy().into_owned())
                    })
                    .unwrap_or_default();
                let mut permissions = Vec::new();
                if let Some(list) = manifest.get("permissions").and_then(|v| v.as_array()) {
                    for p in list {
                        if let Some(s) = p.as_str() {
                            permissions.push(s.to_string());
                        }
                    }
                }
                if let Some(list) = manifest.get("host_permissions").and_then(|v| v.as_array()) {
                    for p in list {
                        if let Some(s) = p.as_str() {
                            permissions.push(s.to_string());
                        }
                    }
                }
                let (risk, reason) = extension_risk(&ext_name, &permissions, from_store, update_url, location);
                if risk >= Severity::Medium {
                    let mut finding = Finding::new(
                        Module::Browser,
                        format!("Расширение: {ext_name}"),
                        if ext_path.is_empty() { id.clone() } else { ext_path.clone() },
                    )
                    .with(
                        "Браузеры",
                        risk,
                        reason.clone(),
                        format!("Анализ расширений {name}"),
                        "Откройте список расширений браузера и удалите вручную",
                        ActionKind::None,
                        false,
                    )
                    .detail("Браузер", name)
                    .detail("ID расширения", id.clone())
                    .detail("Версия", version.clone())
                    .detail("Источник", if from_store { "Интернет-магазин" } else { "Установлено извне" })
                    .detail("Разрешения", permissions.iter().take(10).cloned().collect::<Vec<_>>().join(", "));
                    if !ext_path.is_empty() {
                        finding = finding.detail("Папка", ext_path.clone());
                    }
                    finding.payload = serde_json::json!({
                        "kind": "extension",
                        "browser": name,
                        "exe": info.exe,
                        "id": id,
                        "path": ext_path,
                        "enabled": enabled,
                    });
                    findings.push(finding);
                }
                info.extensions.push(ExtensionInfo {
                    browser: name.into(),
                    id: id.clone(),
                    name: ext_name,
                    version,
                    publisher: String::new(),
                    path: ext_path,
                    permissions,
                    risk,
                    reason,
                    enabled,
                    from_store,
                });
            }
        }
    }
}

fn chromium_profiles(data: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let state = read_json(&data.join("Local State"));
    if let Some(cache) = state
        .as_ref()
        .and_then(|v| v.pointer("/profile/info_cache"))
        .and_then(|v| v.as_object())
    {
        for key in cache.keys() {
            let path = data.join(key);
            if path.is_dir() {
                profiles.push(path);
            }
        }
    }
    if profiles.is_empty() {
        let default = data.join("Default");
        if default.is_dir() {
            profiles.push(default);
        }
        if let Ok(items) = std::fs::read_dir(data) {
            for item in items.flatten() {
                let path = item.path();
                if path.is_dir() {
                    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if fname.starts_with("Profile ") {
                        profiles.push(path);
                    }
                }
            }
        }
    }
    profiles.sort();
    profiles.dedup();
    profiles
}

fn find_extension_dir(profile: &Path, id: &str) -> Option<PathBuf> {
    let base = profile.join("Extensions").join(id);
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&base)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.pop()
}

fn extension_risk(
    name: &str,
    permissions: &[String],
    from_store: bool,
    update_url: &str,
    location: u64,
) -> (Severity, String) {
    let mut score = 0;
    let mut reasons = Vec::new();
    if !from_store {
        score += 2;
        reasons.push("установлено не из магазина");
    }
    if update_url.is_empty() {
        score += 1;
        reasons.push("нет адреса обновления");
    }
    if location == 10 {
        score += 1;
        reasons.push("загружено распакованным");
    }
    let high = [
        "proxy",
        "management",
        "nativeMessaging",
        "debugger",
        "desktopCapture",
        "webRequestBlocking",
        "<all_urls>",
        "privacy",
        "clipboardRead",
        "clipboardWrite",
    ];
    let medium = ["cookies", "history", "tabs", "webRequest", "downloads", "bookmarks"];
    for permission in permissions {
        if high.iter().any(|h| permission.eq_ignore_ascii_case(h)) {
            score += 2;
            reasons.push("широкие разрешения");
        } else if medium.iter().any(|m| permission.eq_ignore_ascii_case(m)) {
            score += 1;
        }
    }
    let lower = name.to_lowercase();
    for word in [
        "coupon", "search", "adblock", "save", "price", "shop", "vpn", "pdf", "download",
        "youtube", "facebook", "instagram", "helper", "toolbar", "скидк", "купон", "поиск",
    ] {
        if lower.contains(word) {
            score += 1;
            reasons.push("название типично для рекламных расширений");
            break;
        }
    }
    if permissions.iter().any(|p| p == "<all_urls>")
        && permissions.iter().any(|p| p.eq_ignore_ascii_case("cookies"))
    {
        score += 2;
    }
    let risk = if score >= 5 {
        Severity::High
    } else if score >= 3 {
        Severity::Medium
    } else if score >= 1 {
        Severity::Low
    } else {
        Severity::Info
    };
    let reason = if reasons.is_empty() {
        "Стандартные разрешения.".into()
    } else {
        format!("Признаки: {}.", reasons.join(", "))
    };
    (risk, reason)
}

fn scan_notifications(name: &str, prefs: &Value, findings: &mut Vec<Finding>) {
    let Some(exceptions) = prefs
        .pointer("/profile/content_settings/exceptions/notifications")
        .and_then(|v| v.as_object())
    else {
        return;
    };
    let allowed: Vec<&String> = exceptions
        .iter()
        .filter(|(_, v)| v.get("setting").and_then(|s| s.as_u64()) == Some(1))
        .map(|(k, _)| k)
        .collect();
    if allowed.len() < 15 {
        return;
    }
    let mut finding = Finding::new(
        Module::Browser,
        format!("{name}: уведомления разрешены для {} сайтов", allowed.len()),
        format!("{name} · уведомления"),
    )
    .with(
        "Браузеры",
        Severity::Medium,
        "Большое число сайтов может показывать уведомления, в том числе рекламные.",
        format!("Настройки {name}"),
        "Проверьте разрешения на уведомления в браузере",
        ActionKind::None,
        false,
    );
    for site in allowed.iter().take(10) {
        finding = finding.detail("Сайт", (*site).clone());
    }
    findings.push(finding);
}

fn scan_policies(key_path: &str, browser: &str, info: &mut BrowserInfo, findings: &mut Vec<Finding>) {
    for (hive, hive_name) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(key_path, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        for (name, _) in key.enum_values().flatten() {
            let value = read_reg_value(&key, &name);
            if value.is_empty() {
                continue;
            }
            info.policies.push((name.clone(), value.clone()));
            let (severity, reason) = policy_risk(&name, &value);
            if severity == Severity::Info {
                continue;
            }
            let full_key = format!(r"{hive_name}\{key_path}");
            let mut finding = Finding::new(
                Module::Browser,
                format!("{browser}: политика {name}"),
                full_key.clone(),
            )
            .with(
                "Браузеры",
                severity,
                reason,
                format!("Политика {browser}"),
                "Удалить политику с резервной копией реестра",
                ActionKind::RemoveBrowserPolicy,
                false,
            )
            .detail("Браузер", browser)
            .detail("Значение", value.clone())
            .detail("Ветка", full_key.clone());
            finding.payload = serde_json::json!({
                "kind": "registry_value",
                "key": full_key,
                "name": name,
                "value": value,
            });
            findings.push(finding);
        }
    }
}

fn policy_risk(name: &str, value: &str) -> (Severity, String) {
    match name {
        "ExtensionInstallForcelist" => (
            Severity::High,
            "Политика принудительно устанавливает расширения без согласия пользователя.".into(),
        ),
        "ExtensionInstallSources" => (
            Severity::Medium,
            "Политика разрешает установку расширений из сторонних источников.".into(),
        ),
        "ProxyMode" if !value.eq_ignore_ascii_case("direct") => (
            Severity::High,
            "Браузер направлен через прокси-сервер, заданный политикой.".into(),
        ),
        "ProxyServer" => (
            Severity::Medium,
            "В политике задан прокси-сервер.".into(),
        ),
        "HomepageLocation" => (
            Severity::Medium,
            "Домашняя страница принудительно задана политикой.".into(),
        ),
        "RestoreOnStartupURLs" => (
            Severity::Low,
            "Стартовые страницы заданы политикой.".into(),
        ),
        "DefaultSearchProviderSearchURL" | "DefaultSearchProviderName" => (
            Severity::Medium,
            "Поисковая система принудительно задана политикой.".into(),
        ),
        "DNSOverHttpsMode" if value.eq_ignore_ascii_case("off") => (
            Severity::Low,
            "DNS-over-HTTPS отключён политикой.".into(),
        ),
        _ => (Severity::Info, String::new()),
    }
}

fn read_reg_value(key: &RegKey, name: &str) -> String {
    if let Ok(v) = key.get_value::<String, _>(name) {
        return v;
    }
    if let Ok(v) = key.get_value::<Vec<String>, _>(name) {
        return v.join("; ");
    }
    if let Ok(v) = key.get_value::<u32, _>(name) {
        return v.to_string();
    }
    String::new()
}

fn homepage_finding(browser: &str, homepage: &str, exe: &str) -> Option<Finding> {
    let lower = homepage.to_lowercase();
    if lower.is_empty()
        || lower == "about:newtab"
        || lower == "chrome://newtab/"
        || lower == "edge://newtab/"
        || lower == "about:home"
    {
        return None;
    }
    let hijack = hijack_domains();
    if !hijack.iter().any(|d| lower.contains(d)) {
        return None;
    }
    let mut finding = Finding::new(
        Module::Browser,
        format!("{browser}: подозрительная домашняя страница"),
        homepage.to_string(),
    )
    .with(
        "Браузеры",
        Severity::High,
        "Домашняя страница указывает на известный поисковый угонщик.",
        format!("Настройки {browser}"),
        "Сбросьте домашнюю страницу в браузере",
        ActionKind::None,
        false,
    )
    .detail("Браузер", browser);
    finding.payload = serde_json::json!({"kind":"browser_open","exe":exe,"url":"settings"});
    Some(finding)
}

fn search_finding(browser: &str, search: &str) -> Option<Finding> {
    let lower = search.to_lowercase();
    let hijack = hijack_domains();
    if !hijack.iter().any(|d| lower.contains(d)) {
        return None;
    }
    Some(
        Finding::new(
            Module::Browser,
            format!("{browser}: подозрительная поисковая система"),
            search.to_string(),
        )
        .with(
            "Браузеры",
            Severity::High,
            "Поисковая система совпадает с известным угонщиком поиска.",
            format!("Настройки {browser}"),
            "Сбросьте поисковую систему в браузере",
            ActionKind::None,
            false,
        )
        .detail("Браузер", browser),
    )
}

fn hijack_domains() -> Vec<&'static str> {
    vec![
        "ask.com",
        "conduit.com",
        "trovi.com",
        "vosteran.com",
        "istartsurf.com",
        "snap.do",
        "mysearch.com",
        "searchawesome",
        "mindspark",
        "mywebsearch",
        "delta-search",
        "babylon",
        "hao123",
        "2345.com",
        "amigo",
    ]
}

fn scan_firefox(roaming: PathBuf, pf: PathBuf, report: &mut BrowserReport) {
    let profiles_ini = roaming.join(r"Mozilla\Firefox\profiles.ini");
    let exe = [
        pf.join(r"Mozilla Firefox\firefox.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .map(|p| p.to_string_lossy().into_owned())
    .unwrap_or_default();
    if !profiles_ini.exists() && exe.is_empty() {
        return;
    }
    let mut info = BrowserInfo {
        name: "Mozilla Firefox".into(),
        exe,
        user_data: profiles_ini.to_string_lossy().into_owned(),
        installed: true,
        ..Default::default()
    };
    let profiles = firefox_profiles(&roaming, &profiles_ini);
    info.profile_count = profiles.len();
    for profile in profiles {
        let prefs = parse_firefox_prefs(&profile.join("prefs.js"));
        if let Some(home) = prefs.get("browser.startup.homepage") {
            if info.homepage.is_empty() {
                info.homepage = home.clone();
            }
            if let Some(f) = homepage_finding("Mozilla Firefox", home, &info.exe) {
                report.findings.push(f);
            }
        }
        if let Some(search) = prefs.get("browser.search.defaultenginename") {
            if info.search.is_empty() {
                info.search = search.clone();
            }
        }
        if prefs
            .get("network.proxy.type")
            .map(|v| v != "0" && v != "5")
            .unwrap_or(false)
        {
            report.findings.push(
                Finding::new(
                    Module::Browser,
                    "Firefox: включён прокси",
                    profile.to_string_lossy(),
                )
                .with(
                    "Браузеры",
                    Severity::Medium,
                    "В настройках Firefox задан прокси-сервер.",
                    "prefs.js",
                    "Проверьте настройки прокси Firefox",
                    ActionKind::None,
                    false,
                ),
            );
        }
        scan_firefox_extensions(&profile, &mut info, &mut report.findings);
    }
    let policy_file = PathBuf::from(r"C:\Program Files\Mozilla Firefox\distribution\policies.json");
    if let Some(value) = read_json(&policy_file) {
        if let Some(policies) = value.get("policies").and_then(|v| v.as_object()) {
            for (name, val) in policies {
                info.policies.push((name.clone(), val.to_string()));
                let severity = match name.as_str() {
                    "ExtensionSettings" | "ExtensionsToInstall" => Severity::High,
                    "Proxy" => Severity::High,
                    "Homepage" => Severity::Medium,
                    _ => Severity::Info,
                };
                if severity == Severity::Info {
                    continue;
                }
                report.findings.push(
                    Finding::new(
                        Module::Browser,
                        format!("Firefox: политика {name}"),
                        policy_file.to_string_lossy(),
                    )
                    .with(
                        "Браузеры",
                        severity,
                        "Политика Firefox задана администратором или сторонней программой.",
                        "policies.json",
                        "Проверьте файл политики Firefox",
                        ActionKind::None,
                        false,
                    )
                    .detail("Значение", val.to_string()),
                );
            }
        }
    }
    report.browsers.push(info);
}

fn firefox_profiles(roaming: &Path, ini: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    if let Ok(text) = std::fs::read_to_string(ini) {
        let mut in_profile = false;
        let mut path = String::new();
        let mut is_relative = true;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                if in_profile && !path.is_empty() {
                    let full = if is_relative {
                        roaming.join("Mozilla/Firefox").join(&path)
                    } else {
                        PathBuf::from(&path)
                    };
                    if full.is_dir() {
                        profiles.push(full);
                    }
                }
                in_profile = line.eq_ignore_ascii_case("[Profile");
                path.clear();
                is_relative = true;
            } else if let Some(v) = line.strip_prefix("Path=") {
                path = v.to_string();
            } else if let Some(v) = line.strip_prefix("IsRelative=") {
                is_relative = v.trim() == "1";
            }
        }
        if in_profile && !path.is_empty() {
            let full = if is_relative {
                roaming.join("Mozilla/Firefox").join(&path)
            } else {
                PathBuf::from(&path)
            };
            if full.is_dir() {
                profiles.push(full);
            }
        }
    }
    if profiles.is_empty() {
        let base = roaming.join("Mozilla/Firefox/Profiles");
        if let Ok(items) = std::fs::read_dir(base) {
            for item in items.flatten() {
                if item.path().is_dir() {
                    profiles.push(item.path());
                }
            }
        }
    }
    profiles
}

fn parse_firefox_prefs(path: &Path) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("user_pref(") else {
            continue;
        };
        let Some(comma) = rest.find(',') else { continue };
        let key = rest[..comma].trim().trim_matches('"').to_string();
        let value = rest[comma + 1..]
            .trim()
            .trim_end_matches(");")
            .trim()
            .trim_matches('"')
            .to_string();
        map.insert(key, value);
    }
    map
}

fn scan_firefox_extensions(profile: &Path, info: &mut BrowserInfo, findings: &mut Vec<Finding>) {
    let Some(value) = read_json(&profile.join("extensions.json")) else {
        return;
    };
    let Some(addons) = value.get("addons").and_then(|v| v.as_array()) else {
        return;
    };
    for addon in addons {
        if addon.get("type").and_then(|v| v.as_str()) != Some("extension") {
            continue;
        }
        let name = addon
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("Расширение")
            .to_string();
        let id = addon
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let version = addon
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let active = addon.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        let signed = addon.get("signedState").and_then(|v| v.as_i64()).unwrap_or(0);
        let location = addon
            .get("location")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut risk = Severity::Info;
        let mut reason = "Стандартное расширение.".to_string();
        if !active {
            risk = Severity::Info;
            reason = "Отключено.".into();
        } else if signed != 2 {
            risk = Severity::Medium;
            reason = "Расширение без действительной подписи Mozilla.".into();
        } else if location != "app-profile" && location != "app-global" {
            risk = Severity::Low;
            reason = "Нестандартное расположение расширения.".into();
        }
        let lower = name.to_lowercase();
        if ["coupon", "search", "save", "price", "vpn", "toolbar", "скидк", "купон"]
            .iter()
            .any(|w| lower.contains(w))
        {
            risk = Severity::Medium;
            reason = "Название типично для рекламных расширений.".into();
        }
        if risk >= Severity::Medium {
            findings.push(
                Finding::new(
                    Module::Browser,
                    format!("Расширение Firefox: {name}"),
                    format!("{id}"),
                )
                .with(
                    "Браузеры",
                    risk,
                    reason.clone(),
                    "Анализ расширений Firefox",
                    "Откройте about:addons и удалите расширение вручную",
                    ActionKind::None,
                    false,
                )
                .detail("Браузер", "Mozilla Firefox")
                .detail("ID", id.clone())
                .detail("Версия", version.clone())
                .detail("Подпись", if signed == 2 { "действительна" } else { "нет" }),
            );
        }
        info.extensions.push(ExtensionInfo {
            browser: "Mozilla Firefox".into(),
            id,
            name,
            version,
            publisher: String::new(),
            path: profile.to_string_lossy().into_owned(),
            permissions: Vec::new(),
            risk,
            reason,
            enabled: active,
            from_store: signed == 2,
        });
    }
}

fn scan_shortcuts(findings: &mut Vec<Finding>) {
    let script = r#"
$sh=New-Object -ComObject WScript.Shell;
$dirs=@("$env:USERPROFILE\Desktop","$env:PUBLIC\Desktop","$env:APPDATA\Microsoft\Windows\Start Menu\Programs","$env:ProgramData\Microsoft\Windows\Start Menu\Programs");
$out=@();
foreach($d in $dirs){
  if(Test-Path -LiteralPath $d){
    Get-ChildItem -LiteralPath $d -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
      try{
        $s=$sh.CreateShortcut($_.FullName);
        if($s.TargetPath){ [pscustomobject]@{lnk=$_.FullName;target=$s.TargetPath;args=$s.Arguments} }
      }catch{}
    }
  }
}
if($out){ $out | ConvertTo-Json -Depth 3 -Compress }
"#;
    let Ok(value) = util::powershell_json(script, std::time::Duration::from_secs(60)) else {
        return;
    };
    let items = match value {
        Value::Array(v) => v,
        Value::Object(_) => vec![value],
        _ => return,
    };
    for item in items {
        let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("");
        let args = item.get("args").and_then(|v| v.as_str()).unwrap_or("");
        let lnk = item.get("lnk").and_then(|v| v.as_str()).unwrap_or("");
        if target.is_empty() || args.trim().is_empty() {
            continue;
        }
        let lower_target = target.to_lowercase();
        let is_browser = [
            "chrome.exe",
            "msedge.exe",
            "brave.exe",
            "opera.exe",
            "browser.exe",
            "firefox.exe",
            "vivaldi.exe",
        ]
        .iter()
        .any(|b| lower_target.ends_with(b));
        if !is_browser {
            continue;
        }
        let lower_args = args.to_lowercase();
        let suspicious = lower_args.contains("http://")
            || lower_args.contains("https://")
            || lower_args.contains("--load-extension")
            || lower_args.contains("--disable-extensions-except")
            || lower_args.contains("--proxy-server")
            || lower_args.contains("--user-data-dir");
        if !suspicious {
            continue;
        }
        let severity = if lower_args.contains("--load-extension") || lower_args.contains("--proxy-server") {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(
            Finding::new(
                Module::Browser,
                "Ярлык браузера с дополнительными аргументами",
                lnk.to_string(),
            )
            .with(
                "Браузеры",
                severity,
                "Ярлык запускает браузер с параметрами, которые могут менять расширения, прокси или стартовую страницу.",
                "Проверка ярлыков",
                "Проверьте ярлык и удалите лишние аргументы вручную",
                ActionKind::None,
                false,
            )
            .detail("Цель", target.to_string())
            .detail("Аргументы", args.to_string()),
        );
    }
}

fn read_json(path: &Path) -> Option<Value> {
    let data = std::fs::read(path).ok()?;
    serde_json::from_slice(&data).ok()
}

pub fn scan(ctx: &mut Ctx) -> Result<(), String> {
    ctx.progress("Проверка браузеров", "Чтение профилей", 0, 2);
    let report = inspect(ctx.settings);
    ctx.outcome.scanned_objects += report.browsers.len() as u64;
    for finding in report.findings {
        if ctx.cancelled() {
            return Ok(());
        }
        ctx.emit(finding);
    }
    ctx.progress("Проверка браузеров", "Готово", 2, 2);
    Ok(())
}
