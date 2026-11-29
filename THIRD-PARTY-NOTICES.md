# Сторонние компоненты и источники данных

ThodCleaner распространяется по лицензии MIT. Ниже перечислены библиотеки, включённые в сборку, и внешние списки, которые загружаются во время работы.

## Библиотеки Rust

| Компонент | Назначение | Лицензия |
|---|---|---|
| eframe / egui / epaint / ecolor | графический интерфейс | MIT OR Apache-2.0 |
| glow, glutin, winit | контекст OpenGL и окно | MIT OR Apache-2.0 |
| rusqlite, libsqlite3-sys, SQLite | локальная база данных | MIT; SQLite — общественное достояние |
| reqwest, hyper, rustls, ring | сетевые запросы и TLS | MIT OR Apache-2.0; ring — ISC |
| serde, serde_json | сериализация | MIT OR Apache-2.0 |
| sha2, base64, uuid, chrono | хеши, кодирование, время | MIT OR Apache-2.0 |
| walkdir, sysinfo | обход файлов и сведения о системе | MIT OR Apache-2.0; Unlicense |
| winreg | работа с реестром Windows | MIT OR Apache-2.0 |
| windows | системные API Windows | MIT OR Apache-2.0 |
| rfd | системные диалоги | MIT |
| image | чтение ICO/PNG | MIT OR Apache-2.0 |
| embed-resource (сборка) | ресурсы Windows | MIT |

Полные тексты лицензий доступны в репозиториях соответствующих проектов и в каталоге `~/.cargo/registry` после сборки.

## Источники блок-листов

Списки скачиваются по требованию пользователя и не входят в пакет. Каждый источник сохраняет свою лицензию; при распространении производных списков учитывайте её условия.

| Источник | Адрес | Лицензия |
|---|---|---|
| StevenBlack Unified Hosts | github.com/StevenBlack/hosts | MIT |
| HaGeZi Pro / Threat Intelligence | github.com/hagezi/dns-blocklists | GPL-3.0 |
| OISD Big | big.oisd.nl | условия OISD (свободное использование) |
| AdAway hosts | adaway.org/hosts.txt | CC BY 3.0 / условия проекта AdAway |

## Данные о программах и вредоносном ПО

- Собственная база нежелательных программ ThodCleaner (`data/pup-db.json`) — MIT, распространяется вместе с программой и обновляется из репозитория проекта.
- Microsoft Defender, Windows Update, SFC, DISM и chkdsk используются через штатные средства Windows; их работа регулируется лицензией Windows.
- MalwareBazaar (abuse.ch) — необязательный запрос по SHA-256 при наличии собственного ключа API; данные предоставляются abuse.ch на условиях их сервиса.
- VirusTotal — необязательный запрос по SHA-256 при наличии собственного ключа API; условия использования определяются Google VirusTotal.
- ClamAV и YARA не поставляются. Если они установлены в системе, ThodCleaner может использовать их локальные базы и утилиты, не изменяя их файлы.

## Шрифты и значки

Интерфейс использует системные шрифты Windows (Segoe UI Variable / Segoe UI) и системный набор символов Segoe MDL2 Assets / Segoe Fluent Icons. Шрифты не поставляются и не устанавливаются. Значок и иллюстрация программы созданы для ThodCleaner.
