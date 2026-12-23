use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Один сервер из подписки или добавленный вручную.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Server {
    /// Стабильный идентификатор (хэш ссылки), он же тег outbound в sing-box.
    pub id: String,
    pub name: String,
    /// Исходная ссылка (пусто, если сервер пришёл из JSON-подписки sing-box).
    #[serde(default)]
    pub link: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// Транспорт и защита для отображения: `tcp · reality`, `xhttp · reality`.
    #[serde(default)]
    pub transport: String,
    /// Готовый outbound sing-box (без тега). None — sing-box такое не умеет.
    #[serde(default)]
    pub outbound: Option<Value>,
    /// Готовый outbound Xray-core (без тега). Нужен для XHTTP, VLESS Encryption и т.п.
    #[serde(default)]
    pub xray: Option<Value>,
    /// Причина, по которой сервер нельзя использовать.
    #[serde(default)]
    pub error: Option<String>,
    /// Закреплённый IP-адрес подключения (когда у сервера несколько рабочих
    /// адресов). None — адрес выбирает ядро само. SNI при этом остаётся доменным.
    #[serde(default)]
    pub pinned_ip: Option<String>,
    /// Дополнительные адреса того же сервера, которые пользователь добавил сам
    /// (IP или хост из панели провайдера). К ним подключается то же имя и ключи.
    #[serde(default)]
    pub extra_addresses: Vec<String>,
    /// Другие адреса этого сервера, найденные приложением автоматически
    /// (провайдер отдаёт полный конфиг с группой эндпоинтов на каждого сервер).
    #[serde(default)]
    pub auto_addresses: Vec<String>,
}

impl Server {
    pub fn usable(&self) -> bool {
        self.outbound.is_some() || self.xray.is_some()
    }

    /// Сервер в России (первый флаг 🇷🇺 в названии), например для «белых списков».
    /// Через него сайты видят российский IP, поэтому автоматически он не
    /// выбирается — только вручную.
    pub fn is_domestic(&self) -> bool {
        self.country().as_deref() == Some("RU")
    }

    /// Страна по флагу в названии: «DE», «NL». None — флага нет.
    pub fn country(&self) -> Option<String> {
        let mut letters = String::new();
        for c in self.name.chars() {
            let u = c as u32;
            if (0x1F1E6..=0x1F1FF).contains(&u) {
                letters.push(char::from_u32(u - 0x1F1E6 + 'A' as u32).unwrap_or('?'));
                if letters.len() == 2 {
                    return Some(letters);
                }
            } else {
                letters.clear();
            }
        }
        None
    }

    /// Тип подключения для подбора замены: протокол и транспорт
    /// (`vless xhttp`, `vless tcp`, `hysteria2`).
    pub fn kind(&self) -> String {
        let net = self.transport.split('·').next().unwrap_or("").trim().to_lowercase();
        if net.is_empty() {
            self.protocol.to_lowercase()
        } else {
            format!("{} {net}", self.protocol.to_lowercase())
        }
    }

    /// Сервер работает только через Xray.
    pub fn needs_xray(&self) -> bool {
        self.outbound.is_none() && self.xray.is_some()
    }

    /// Протоколы поверх UDP нельзя проверить TCP-пингом.
    pub fn is_udp(&self) -> bool {
        matches!(self.protocol.as_str(), "hysteria2" | "tuic" | "hysteria")
    }
}

/// Данные из заголовка `subscription-userinfo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SubInfo {
    pub upload: u64,
    pub download: u64,
    /// 0 — безлимит.
    pub total: u64,
    /// Unix-время окончания, 0 — бессрочно.
    pub expire: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    /// None — локальная группа «Мои серверы».
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub info: Option<SubInfo>,
    #[serde(default)]
    pub updated_at: u64,
    /// Интервал автообновления в часах.
    #[serde(default = "default_interval")]
    pub update_interval_h: u32,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub web_page_url: Option<String>,
    #[serde(default)]
    pub announce: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub servers: Vec<Server>,
}

fn default_interval() -> u32 {
    12
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Виртуальный адаптер: весь трафик системы (нужны права администратора).
    #[default]
    Tun,
    /// Системный HTTP/SOCKS-прокси Windows.
    Proxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    /// Раздельное туннелирование по приложениям выключено.
    #[default]
    Off,
    /// Через VPN идут только выбранные приложения.
    Include,
    /// Через VPN идёт всё, кроме выбранных приложений.
    Exclude,
}

/// Каким ядром подключаться к VLESS/VMess/Trojan.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum CoreChoice {
    /// sing-box, а Xray — только там, где sing-box не умеет (XHTTP и т.п.).
    #[default]
    Auto,
    /// Все VLESS/VMess/Trojan через Xray-core.
    Xray,
}

/// Специальное значение `AppRoute::server` / `SiteRoute::server` для обхода VPN напрямую.
pub const ROUTE_DIRECT: &str = "direct";
/// Специальное значение `AppRoute::server` / `SiteRoute::server` для маршрутизации
/// через активное подключение VPN (любой выбранный сервер или автовыбор).
pub const ROUTE_PROXY: &str = "__proxy";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppRoute {
    pub app: String,
    /// `None` блокирует доступ в сеть, `Some("direct")` пускает напрямую мимо VPN,
    /// иначе — стабильный ID сервера.
    pub server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SiteRoute {
    /// Домен, ссылка (`https://...`), маска (`*.ru`), IP или подсеть (`1.2.3.4/24`).
    pub site: String,
    /// `None` блокирует доступ в сеть, `Some("direct")` пускает напрямую мимо VPN,
    /// иначе — стабильный ID сервера.
    pub server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitTunnel {
    #[serde(default)]
    pub app_routes: Vec<AppRoute>,
    #[serde(default)]
    pub site_routes: Vec<SiteRoute>,
    #[serde(default)]
    pub app_mode: AppMode,
    /// Приложения для режима «через VPN только выбранные».
    /// Windows: имена процессов (`chrome.exe`), полные пути или папки (`C:\Games\`).
    /// Android: имена пакетов (`org.telegram.messenger`).
    #[serde(default)]
    pub apps_include: Vec<String>,
    /// Приложения для режима «всё через VPN, кроме выбранных».
    #[serde(default)]
    pub apps_exclude: Vec<String>,
    /// Старый общий список (до версии 1.1). Переносится в список текущего режима.
    #[serde(default, skip_serializing)]
    pub apps: Vec<String>,
    /// Домены/IP/подсети, которые всегда идут через VPN.
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    /// Домены/IP/подсети, которые всегда идут напрямую.
    #[serde(default)]
    pub direct_domains: Vec<String>,
    /// Российские сайты и IP напрямую.
    #[serde(default = "yes")]
    pub ru_direct: bool,
}

impl Default for SplitTunnel {
    fn default() -> Self {
        Self {
            app_mode: AppMode::Off,
            app_routes: vec![],
            site_routes: vec![],
            apps_include: vec![],
            apps_exclude: vec![],
            apps: vec![],
            proxy_domains: vec![],
            direct_domains: vec![],
            ru_direct: true,
        }
    }
}

impl SplitTunnel {
    /// Переносит старый общий список в список текущего режима и чистит дубли.
    pub fn normalize(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.app_routes.retain_mut(|rule| {
            rule.app = rule.app.trim().to_string();
            !rule.app.is_empty() && seen.insert(rule.app.to_lowercase())
        });
        let mut seen_sites = std::collections::HashSet::new();
        self.site_routes.retain_mut(|rule| {
            rule.site = rule.site.trim().to_string();
            !rule.site.is_empty() && seen_sites.insert(rule.site.to_lowercase())
        });
        // Переносим старые списки доменов (direct_domains / proxy_domains) в
        // единый список правил site_routes, чтобы они были видны и редактируемы в UI.
        for site in std::mem::take(&mut self.direct_domains) {
            let site = site.trim().to_string();
            if !site.is_empty() && seen_sites.insert(site.to_lowercase()) {
                self.site_routes.push(SiteRoute { site, server: Some(ROUTE_DIRECT.into()) });
            }
        }
        for site in std::mem::take(&mut self.proxy_domains) {
            let site = site.trim().to_string();
            if !site.is_empty() && seen_sites.insert(site.to_lowercase()) {
                self.site_routes.push(SiteRoute { site, server: Some(ROUTE_PROXY.into()) });
            }
        }
        if !self.apps.is_empty() {
            let old = std::mem::take(&mut self.apps);
            let target = match self.app_mode {
                AppMode::Include => &mut self.apps_include,
                _ => &mut self.apps_exclude,
            };
            if target.is_empty() {
                *target = old;
            }
        }
        for list in [&mut self.apps_include, &mut self.apps_exclude] {
            let mut seen = std::collections::HashSet::new();
            list.retain(|a| {
                let a = a.trim();
                !a.is_empty() && seen.insert(a.to_lowercase())
            });
        }
    }

    /// Список приложений активного режима.
    pub fn active_apps(&self) -> &[String] {
        match self.app_mode {
            AppMode::Off => &[],
            AppMode::Include => &self.apps_include,
            AppMode::Exclude => &self.apps_exclude,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub mode: Mode,
    /// Порт локального прокси в режиме «Системный прокси». 0 — случайный при каждом
    /// подключении (так сайтам и программам сложнее найти прокси сканированием портов).
    #[serde(default)]
    pub mixed_port: u16,
    #[serde(default)]
    pub core: CoreChoice,
    /// DNS через VPN: `https://1.1.1.1/dns-query`, `tls://8.8.8.8`, `8.8.8.8`.
    #[serde(default = "dns_remote")]
    pub dns_remote: String,
    /// Блокировка рекламы через AdGuard DNS поверх VPN (по умолчанию выключено).
    #[serde(default)]
    pub block_ads: bool,
    /// DNS напрямую: `77.88.8.8`, `https://dns.yandex.ru/dns-query` или `local`.
    #[serde(default = "dns_direct")]
    pub dns_direct: String,
    #[serde(default)]
    pub ipv6: bool,
    /// Раздавать VPN в подтверждённых локальных сетях Android без пароля.
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "p_lan")]
    pub lan_port: u16,
    #[serde(default)]
    pub lan_password: String,
    /// Запуск вместе с Windows.
    #[serde(default)]
    pub autostart: bool,
    /// Подключаться при запуске приложения.
    #[serde(default)]
    pub auto_connect: bool,
    /// Если выбранный сервер перестал отвечать — переключиться на похожий
    /// рабочий сервер (см. `switch_order`).
    #[serde(default = "yes")]
    pub auto_switch: bool,
    /// Порядок подбора замены неработающему серверу: `type` — такой же тип
    /// подключения, `country` — та же страна, `subscription` — та же подписка.
    /// Остальные серверы идут после, от быстрых к медленным.
    #[serde(default = "switch_order")]
    pub switch_order: Vec<String>,
    /// Если в режиме TUN нет интернета — переключиться на системный прокси.
    #[serde(default = "yes")]
    pub tun_fallback: bool,
    /// Блокировать интернет, если VPN неожиданно отключился.
    #[serde(default)]
    pub kill_switch: bool,
    /// Android: показывать уведомление о работе VPN в шторке.
    #[serde(default = "yes")]
    pub notification: bool,
    #[serde(default = "user_agent")]
    pub user_agent: String,
    #[serde(default)]
    pub split: SplitTunnel,
    #[serde(default = "log_level")]
    pub log_level: String,
}

fn switch_order() -> Vec<String> {
    vec!["type".into(), "country".into()]
}
fn p_lan() -> u16 {
    2080
}
fn dns_remote() -> String {
    "https://1.1.1.1/dns-query".into()
}
fn dns_direct() -> String {
    "77.88.8.8".into()
}
fn user_agent() -> String {
    // Большинство панелей (Marzban, Remnawave, 3x-ui) по такому UA отдают
    // обычный список ссылок в base64.
    "v2rayN/7.10.0".into()
}
fn log_level() -> String {
    "warn".into()
}

impl Default for Settings {
    fn default() -> Self {
        serde_json::from_str("{}").expect("default settings")
    }
}

/// Параметры запуска ядра. На Android сохранённый профиль можно использовать повторно.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Runtime {
    /// Локальный прокси (0 — не нужен).
    pub mixed_port: u16,
    /// Требовать логин/пароль на служебном прокси (Android и Windows TUN).
    pub mixed_auth: bool,
    pub clash_port: u16,
    pub secret: String,
    pub socks_user: String,
    pub socks_pass: String,
    /// Порты SOCKS-входов Xray, по одному на сервер.
    pub xray_ports: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Platform {
    #[default]
    Windows,
    Android,
}

/// Что выбрано для подключения.
#[derive(Debug, Clone, PartialEq)]
pub enum Selection {
    /// Конкретный сервер.
    Server(String),
    /// Автовыбор по пингу внутри подписки.
    Auto(String),
    /// «Автовыбор+»: лучший сервер из всех подписок.
    AutoAll,
}

impl Selection {
    pub const AUTO_PREFIX: &'static str = "auto:";
    pub const AUTO_ALL: &'static str = "auto+";

    pub fn parse(s: &str) -> Selection {
        if s == Self::AUTO_ALL {
            return Selection::AutoAll;
        }
        match s.strip_prefix(Self::AUTO_PREFIX) {
            Some(sub) => Selection::Auto(sub.to_string()),
            None => Selection::Server(s.to_string()),
        }
    }

    pub fn is_auto(&self) -> bool {
        !matches!(self, Selection::Server(_))
    }
}

/// Тег группы автовыбора подписки в sing-box.
pub fn auto_tag(sub_id: &str) -> String {
    format!("auto-{sub_id}")
}
