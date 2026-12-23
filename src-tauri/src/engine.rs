//! Состояние приложения, подписки и управление процессами sing-box и Xray.
//! Общий код для Windows и Android.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use tunnelka_core::singbox::{self, BuildInput, TAG_AUTO, TAG_PROXY, URL_TEST};
use tunnelka_core::subscription::{self, Fetched};
use tunnelka_core::failover::{self, Candidate};
use tunnelka_core::{auto_tag, AppMode, AppRoute, Mode, Platform, Runtime, Selection, Server, Settings, Subscription};

use crate::{autostart, killswitch, sysproxy};

pub const MANUAL_SUB: &str = "manual";
const MAX_LOG_LINES: usize = 800;

pub const PLATFORM: Platform = if cfg!(target_os = "android") {
    Platform::Android
} else {
    Platform::Windows
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Свободные локальные порты (выбирает система).
fn free_ports(n: usize) -> Result<Vec<u16>, String> {
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind(("127.0.0.1", 0)))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("нет свободных портов: {e}"))?;
    listeners
        .iter()
        .map(|l| l.local_addr().map(|a| a.port()).map_err(|e| e.to_string()))
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Persisted {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    /// id сервера или `auto:<id подписки>`.
    #[serde(default)]
    pub selected: Option<String>,
    /// Версия разбора подписок. Если приложение стало разбирать их иначе,
    /// подписки перезагружаются при запуске.
    #[serde(default)]
    pub format: u32,
}

/// 3 — конфиги Xray подписок сохраняются целиком (цепочки, балансировщики, DNS).
const FORMAT: u32 = 3;

#[derive(Default)]
struct Rt {
    child: Option<Child>,
    /// Xray запускается, только если в подписке есть серверы для него.
    xray: Option<Child>,
    started_at: u64,
    active_sub: Option<String>,
    sysproxy_on: bool,
    kill_switch_failed: bool,
    /// Android: туннель VpnService поднят.
    vpn_on: bool,
    sharing_port: u16,
    last_error: Option<String>,
    /// Сообщение для пользователя (например, о переходе на системный прокси).
    notice: Option<String>,
    busy: bool,
    /// Android: VPN на паузе (из уведомления).
    paused: bool,
    /// Идёт фоновая проверка интернета после подключения.
    checking: bool,
    /// Адрес, с которым сайты видят пользователя через VPN: (IP, место).
    exit: Option<(String, String)>,
    /// Номер подключения: фоновая проверка не трогает более новое подключение.
    gen: u64,
    /// Режим, в котором реально работает подключение.
    mode: Mode,
    run: Runtime,
    /// Серверы с автовыбором внутри: id → теги частей (см. singbox::Built).
    groups: HashMap<String, Vec<String>>,
    /// Что есть в работающем конфиге: серверы всех подписок и группы
    /// автовыбора. Между ними переключаемся без переподключения.
    tags: std::collections::HashSet<String>,
    /// Работающий конфиг собран для «белого интернета» (всё через сервер).
    domestic: bool,
    /// Группы автовыбора: тег → серверы (зарубежные, затем российские).
    autos: HashMap<String, Vec<String>>,
    /// Предупреждение показано из-за сбоя связи: убрать, когда связь вернётся.
    health_notice: bool,
    /// Результаты идущей проверки пинга (приложение показывает их по мере готовности).
    ping_partial: HashMap<String, i64>,
    /// Скачивание обновления: (получено, всего) байт.
    update_progress: (u64, u64),
    /// Проверенный адрес файла обновления из последней проверки релизов.
    update_url: Option<String>,
    /// Android: время последнего переключения сервера VPN-сервисом, мс.
    monitor_at: u64,
}

/// Один адрес сервера для списка выбора IP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerIp {
    /// Доменное имя (пусто, если адрес уже IP).
    pub host: String,
    /// Разрешённый или добавленный пользователем IP (пусто, если домен не разрешился).
    pub ip: String,
    /// Исходная строка из `extra_addresses`, если этот адрес добавил пользователь.
    #[serde(default)]
    pub custom: Option<String>,
    /// Порт узла (если отличается от основного порта сервера, например в балансировщике).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub platform: &'static str,
    pub running: bool,
    pub busy: bool,
    /// Режим текущего подключения (или из настроек, если отключено).
    pub mode: Mode,
    pub started_at: u64,
    pub selected: Option<String>,
    pub selected_name: Option<String>,
    pub selected_protocol: Option<String>,
    pub active_sub: Option<String>,
    pub last_error: Option<String>,
    pub notice: Option<String>,
    pub core_found: bool,
    pub xray_found: bool,
    pub mixed_port: u16,
    pub kill_switch_requested: bool,
    pub kill_switch_status: killswitch::Protection,
    pub kill_switch_can_restore: bool,
    pub domestic: bool,
    pub sharing_port: u16,
    /// Android: VPN на паузе.
    pub paused: bool,
    /// Идёт проверка, что через VPN есть интернет.
    pub checking: bool,
    /// IP, с которым сайты видят пользователя через VPN, и где он находится.
    pub exit_ip: Option<String>,
    pub exit_place: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Traffic {
    pub up: u64,
    pub down: u64,
    pub connections: usize,
}

pub struct Paths {
    pub data: PathBuf,
    /// Android: папка профиля VPN-сервиса (конфиги ядер, журнал, кэш).
    pub vpn_dir: PathBuf,
    pub state: PathBuf,
    pub config: PathBuf,
    pub singbox: PathBuf,
    pub xray: PathBuf,
    pub xray_config: PathBuf,
    pub ruleset_dir: PathBuf,
}

/// Имена файлов ядер. На Android они лежат среди нативных библиотек
/// (только оттуда система разрешает запускать исполняемые файлы).
#[cfg(target_os = "android")]
pub const SINGBOX_EXE: &str = "libsingbox.so";
#[cfg(target_os = "android")]
pub const XRAY_EXE: &str = "libxray.so";
#[cfg(windows)]
pub const SINGBOX_EXE: &str = "sing-box.exe";
#[cfg(windows)]
pub const XRAY_EXE: &str = "xray.exe";
#[cfg(not(any(windows, target_os = "android")))]
pub const SINGBOX_EXE: &str = "sing-box";
#[cfg(not(any(windows, target_os = "android")))]
pub const XRAY_EXE: &str = "xray";

impl Paths {
    /// `core_dir` — явная папка с ядрами (Android: nativeLibraryDir).
    pub fn new(data: PathBuf, resource: Option<PathBuf>, core_dir: Option<PathBuf>) -> Self {
        let android_core = core_dir.is_some();
        let core_dir = core_dir.unwrap_or_else(|| {
            // Где искать ядро: ресурсы установщика, рядом с exe, папка данных.
            let mut candidates = vec![];
            if let Some(r) = &resource {
                candidates.push(r.join("core"));
            }
            if let Ok(cur) = std::env::current_exe() {
                if let Some(dir) = cur.parent() {
                    candidates.push(dir.join("core"));
                    candidates.push(dir.to_path_buf());
                }
            }
            candidates.push(data.join("core"));
            candidates
                .iter()
                .find(|d| d.join(SINGBOX_EXE).exists())
                .cloned()
                .unwrap_or_else(|| data.join("core"))
        });
        // Android: sing-box следит за изменениями файлов правил, а папку нативных
        // библиотек читать целиком нельзя — копируем базы в папку данных.
        let ruleset_dir = if android_core {
            let rules = data.join("rules");
            let _ = std::fs::create_dir_all(&rules);
            for f in [
                singbox::RULESET_GEOSITE_RU_ANDROID,
                singbox::RULESET_GEOIP_RU_ANDROID,
            ] {
                let src = core_dir.join(f);
                let dst = rules.join(f);
                let stale = match (std::fs::metadata(&src), std::fs::metadata(&dst)) {
                    (Ok(a), Ok(b)) => a.len() != b.len(),
                    (Ok(_), Err(_)) => true,
                    _ => false,
                };
                if stale {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
            rules
        } else {
            core_dir.clone()
        };
        // На Android конфиги остаются в закрытой папке приложения: по ним
        // VPN-сервис перезапускает ядра сам (плитка, «Постоянная VPN»).
        let vpn_dir = data.join("vpn");
        let cfg_dir = if android_core {
            let _ = std::fs::create_dir_all(&vpn_dir);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&vpn_dir, std::fs::Permissions::from_mode(0o700));
            }
            vpn_dir.clone()
        } else {
            data.clone()
        };
        Paths {
            state: data.join("state.json"),
            config: cfg_dir.join("config.json"),
            xray_config: cfg_dir.join("xray.json"),
            vpn_dir,
            singbox: core_dir.join(SINGBOX_EXE),
            xray: core_dir.join(XRAY_EXE),
            ruleset_dir,
            data,
        }
    }
}

pub struct Engine {
    pub paths: Paths,
    state: Mutex<Persisted>,
    load_error: Option<String>,
    rt: Mutex<Rt>,
    logs: Arc<Mutex<VecDeque<String>>>,
    http: reqwest::Client,
}

/// Профиль для VPN-сервиса Android: по нему сервис сам запускает ядра.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VpnProfile {
    session: String,
    /// Название сервера для уведомления.
    server: String,
    notify: bool,
    socks_port: u16,
    socks_user: String,
    socks_pass: String,
    app_mode: String,
    apps: Vec<String>,
    #[serde(default)]
    app_routes: Vec<AppRoute>,
    work_dir: String,
    log: String,
    env: HashMap<String, String>,
    processes: Vec<ProcSpec>,
    /// Для приложения: порты и ключи Clash API, если VPN включили без него.
    runtime: Runtime,
    active_sub: String,
    #[serde(default)]
    groups: HashMap<String, Vec<String>>,
    /// Для наблюдения за связью в VPN-сервисе: что выбрано (сервер или группа
    /// автовыбора), можно ли менять сервер и на какие — по ступеням.
    #[serde(default)]
    selected: String,
    #[serde(default)]
    auto_switch: bool,
    #[serde(default)]
    fallback: Vec<Vec<String>>,
    #[serde(default)]
    names: HashMap<String, String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    domestic: bool,
    /// Группы автовыбора и российские серверы: VPN-сервис сам выбирает в них
    /// рабочий сервер, если текущий перестал отвечать.
    #[serde(default)]
    autos: HashMap<String, Vec<String>>,
    #[serde(default)]
    domestic_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProcSpec {
    name: String,
    exe: String,
    args: Vec<String>,
}

fn remove_profile_files(paths: &Paths) -> Result<(), String> {
    // Сначала закрываем вход для плитки, затем удаляем устаревшие данные ядер.
    for path in [paths.vpn_dir.join("profile.json"), paths.config.clone(), paths.xray_config.clone()] {
        match std::fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("не удалось удалить старый профиль VPN: {e}")),
        }
    }
    Ok(())
}

fn read_state(path: &std::path::Path) -> Result<Persisted, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Persisted::default()),
        Err(e) => return Err(e.to_string()),
    };
    let st: Persisted = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if st.format > FORMAT {
        return Err("нужна более новая версия Tunnelka".into());
    }
    Ok(st)
}

impl Engine {
    pub fn load(paths: Paths) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&paths.data);
        let (mut st, load_error) = match read_state(&paths.state) {
            Ok(st) => (st, None),
            Err(e) => (Persisted::default(), Some(format!(
                "Не удалось прочитать state.json ({e}). Файл сохранён без изменений. Проверьте его и перезапустите Tunnelka."
            ))),
        };
        st.settings.split.normalize();
        if st.format < FORMAT {
            for sub in st.subscriptions.iter_mut().filter(|s| s.url.is_some()) {
                sub.updated_at = 0;
            }
            st.format = FORMAT;
        }
        if st.settings.lan_password.is_empty() {
            st.settings.lan_password = random_token()[..12].to_string();
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(12))
            .build()
            .expect("http client");
        let engine = Arc::new(Engine {
            paths,
            state: Mutex::new(st),
            load_error,
            rt: Mutex::new(Rt::default()),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            http,
        });
        if let Some(err) = &engine.load_error {
            engine.log(err.clone());
        } else {
            engine.save();
        }
        // Остатки временной проверки серверов.
        let _ = std::fs::remove_dir_all(engine.paths.data.join("probe"));
        // На Android ядрами управляет VPN-сервис, он может работать и без окна.
        if PLATFORM != Platform::Android {
            crate::procs::kill_orphans(&engine.paths.singbox);
            crate::procs::kill_orphans(&engine.paths.xray);
            // Остатки конфигов с паролями от прошлого запуска.
            let _ = std::fs::remove_file(&engine.paths.config);
            let _ = std::fs::remove_file(&engine.paths.xray_config);
        }
        // Kill switch остался включённым после сбоя приложения или компьютера.
        // Блокировку не снимаем: интернет вернёт только новое подключение или
        // кнопка «Разблокировать интернет».
        if killswitch::has_snapshot(&engine.paths.data) {
            engine.log("[app] осталась политика kill switch с прошлого запуска — проверяем брандмауэр");
        }
        engine
    }

    pub fn log(&self, line: impl Into<String>) {
        push_log(&self.logs, line.into());
    }

    pub fn logs(&self) -> Vec<String> {
        let mut out: Vec<String> = self.logs.lock().unwrap().iter().cloned().collect();
        if PLATFORM == Platform::Android {
            // Ядра на Android запускает VPN-сервис и пишет их вывод в файл.
            if let Ok(text) = std::fs::read_to_string(self.core_log()) {
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                let from = lines.len().saturating_sub(MAX_LOG_LINES / 2);
                out.extend(lines[from..].iter().map(|l| l.to_string()));
            }
        }
        out
    }

    pub fn clear_logs(&self) {
        self.logs.lock().unwrap().clear();
        if PLATFORM == Platform::Android {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(self.core_log()) {
                let _ = f.set_len(0);
            }
        }
    }

    fn core_log(&self) -> PathBuf {
        self.paths.vpn_dir.join("core.log")
    }

    fn profile_path(&self) -> PathBuf {
        self.paths.vpn_dir.join("profile.json")
    }

    fn writable(&self) -> Result<(), String> {
        match &self.load_error {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    fn save(&self) {
        if self.load_error.is_some() {
            return;
        }
        // Сериализуем и заменяем файл под одной блокировкой, включая общую временную копию.
        let st = self.state.lock().unwrap();
        let tmp = self.paths.state.with_extension("json.tmp");
        let result = serde_json::to_vec_pretty(&*st)
            .map_err(std::io::Error::other)
            .and_then(|text| std::fs::write(&tmp, text))
            .and_then(|_| std::fs::rename(&tmp, &self.paths.state));
        if let Err(e) = result {
            self.log(format!("[app] ошибка сохранения state.json: {e}"));
        }
    }

    pub fn snapshot(&self) -> Persisted {
        self.state.lock().unwrap().clone()
    }

    pub fn settings(&self) -> Settings {
        self.state.lock().unwrap().settings.clone()
    }

    // -----------------------------------------------------------------------
    // Подписки
    // -----------------------------------------------------------------------

    /// Скачивает подписку: напрямую (с запасным DNS-over-HTTPS), а если сайт
    /// подписки заблокирован — через VPN: работающее подключение или временно
    /// запущенное ядро с уже известными серверами. Заодно пробует найти другие
    /// адреса каждого сервера по тому же каналу (см. `enrich_alternatives`).
    async fn fetch(&self, url: &str, seed: &str, sub_id: Option<&str>) -> Result<Fetched, String> {
        let ua = self.state.lock().unwrap().settings.user_agent.clone();
        let first = match subscription::fetch(url, &ua, seed, None).await {
            Ok(mut f) => {
                self.enrich_alternatives(url, &mut f, None).await;
                return Ok(f);
            }
            Err(e) => e,
        };
        if let Some(proxy) = self.live_proxy() {
            self.log("[app] подписка напрямую недоступна, загружаю через подключение");
            let mut f = subscription::fetch(url, &ua, seed, Some(&proxy))
                .await
                .map_err(|e| format!("{first}; через VPN: {e}"))?;
            self.enrich_alternatives(url, &mut f, Some(&proxy)).await;
            return Ok(f);
        }
        let servers = self.servers_for_temp(sub_id);
        if servers.is_empty() {
            return Err(format!(
                "{first}. Похоже, сайт подписки заблокирован — подключитесь к любому VPN и добавьте подписку ещё раз, дальше Tunnelka будет обновлять её через свои серверы"
            ));
        }
        self.log("[app] подписка напрямую недоступна, загружаю через временное подключение");
        let tc = match self.temp_core(&servers, true).await {
            Ok(tc) => tc,
            Err(e) => return Err(format!("{first}; через VPN: {e}")),
        };
        let res = self.fetch_via_temp(&tc, &servers, url, &ua, seed).await;
        let mut f = match res {
            Ok(f) => f,
            Err(e) => {
                drop(tc);
                return Err(format!("{first}; через VPN: {e}"));
            }
        };
        if let Some(proxy) = tc.proxy.as_deref() {
            self.enrich_alternatives(url, &mut f, Some(proxy)).await;
        }
        drop(tc);
        Ok(f)
    }

    /// Best-effort: тот же адрес подписки с User-Agent клиента Xray часто отдаёт
    /// полный конфиг провайдера — массив конфигов, по одному на группу серверов,
    /// с всеми эндпоинтами каждой машины. Из него находим другие адреса каждого
    /// сервера. Не удалось — молча пропускаем.
    async fn enrich_alternatives(&self, url: &str, f: &mut Fetched, via_proxy: Option<&str>) {
        let body = match subscription::fetch_text(url, "v2rayNG/1.8.7", via_proxy).await {
            Ok(b) => b,
            Err(_) => return,
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else { return };
        let map = subscription::alternatives_from_configs(&v);
        if map.is_empty() {
            return;
        }
        let mut found = 0;
        for s in &mut f.servers {
            let alts = map
                .get(&s.address)
                .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(&s.address)).map(|(_, v)| v));
            if let Some(alts) = alts {
                let mut added = false;
                for a in alts {
                    if !a.eq_ignore_ascii_case(&s.address)
                        && !s.auto_addresses.iter().any(|x| x.eq_ignore_ascii_case(a))
                    {
                        s.auto_addresses.push(a.clone());
                        added = true;
                    }
                }
                if added {
                    found += 1;
                }
            }
        }
        if found > 0 {
            self.log(format!("[app] найдены дополнительные адреса серверов: {found} шт."));
        }
    }

    /// Перебирает живые серверы во временном ядре и скачивает подписку через первый рабочий.
    async fn fetch_via_temp(
        &self,
        tc: &TempCore,
        servers: &[Server],
        url: &str,
        ua: &str,
        seed: &str,
    ) -> Result<Fetched, String> {
        use futures::stream::{self, StreamExt};
        let proxy = tc.proxy.clone().unwrap_or_default();
        let candidates: Vec<(String, String)> = servers
            .iter()
            .filter(|s| !s.is_domestic())
            .chain(servers.iter().filter(|s| s.is_domestic()))
            .flat_map(|s| {
                let id = s.id.clone();
                let parts = tc.groups.get(&id).cloned().unwrap_or_else(|| vec![id.clone()]);
                parts.into_iter().map(move |part| (id.clone(), part))
            })
            .collect();
        let mut probes = stream::iter(candidates)
            .map(|(id, part)| async move {
                let ms = proxy_delay(&self.http, &tc.base, &tc.secret, &part, 3500).await?;
                Some((id, part, ms))
            })
            .buffer_unordered(16);
        let mut tried = 0usize;
        let mut last_err = None;
        while let Some(item) = probes.next().await {
            let Some((id, part, _)) = item else { continue };
            if part != id && clash_put_at(&self.http, &tc.base, &tc.secret, &id, &part).await.is_err() {
                continue;
            }
            if clash_put_at(&self.http, &tc.base, &tc.secret, TAG_PROXY, &id).await.is_err() {
                continue;
            }
            match subscription::fetch(url, ua, seed, Some(&proxy)).await {
                Ok(f) => return Ok(f),
                Err(e) => last_err = Some(e),
            }
            tried += 1;
            if tried >= 3 {
                break;
            }
        }
        drop(probes);
        if let Some(err) = last_err {
            return Err(err);
        }
        // На случай «белых списков», где gstatic.com не отвечает, а панель доступна.
        subscription::fetch(url, ua, seed, Some(&proxy)).await
    }

    /// Локальный прокси работающего подключения (если он есть).
    fn live_proxy(&self) -> Option<String> {
        let mut rt = self.rt.lock().unwrap();
        self.reap(&mut rt);
        if !Self::live(&rt) || rt.paused || rt.run.mixed_port == 0 {
            return None;
        }
        Some(if rt.run.mixed_auth {
            format!("http://{}:{}@127.0.0.1:{}", rt.run.socks_user, rt.run.socks_pass, rt.run.mixed_port)
        } else {
            format!("http://127.0.0.1:{}", rt.run.mixed_port)
        })
    }

    /// Серверы для временного подключения: этой подписки или любые известные.
    fn servers_for_temp(&self, sub_id: Option<&str>) -> Vec<Server> {
        let st = self.state.lock().unwrap();
        let mut v: Vec<Server> = sub_id
            .and_then(|id| st.subscriptions.iter().find(|s| s.id == id))
            .map(|s| s.servers.iter().filter(|x| x.usable()).cloned().collect())
            .unwrap_or_default();
        if v.is_empty() {
            v = st
                .subscriptions
                .iter()
                .flat_map(|s| s.servers.iter().filter(|x| x.usable()).cloned())
                .take(40)
                .collect();
        }
        v
    }

    /// Добавляет подписку по ссылке или, если это не http(s), — серверы из текста.
    pub async fn add_subscription(self: &Arc<Self>, input: &str) -> Result<String, String> {
        self.writable()?;
        let input = input.trim();
        if input.is_empty() {
            return Err("вставьте ссылку на подписку или ссылки на серверы".into());
        }
        let is_url = input.starts_with("http://") || input.starts_with("https://");
        if !is_url || input.lines().count() > 1 {
            return self.add_manual(input).map(|_| MANUAL_SUB.to_string());
        }
        if let Some(existing) = self
            .state
            .lock()
            .unwrap()
            .subscriptions
            .iter()
            .find(|s| s.url.as_deref() == Some(input))
        {
            return Err(format!("подписка уже добавлена: «{}»", existing.name));
        }
        let id = random_token()[..12].to_string();
        let f = self.fetch(input, &id, None).await?;
        let host = input
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or("Подписка")
            .to_string();
        let sub = Subscription {
            id: id.clone(),
            name: f.title.clone().unwrap_or(host),
            url: Some(input.to_string()),
            info: f.info.clone(),
            updated_at: now(),
            update_interval_h: f.update_interval_h.unwrap_or(12),
            support_url: f.support_url.clone(),
            web_page_url: f.web_page_url.clone(),
            announce: f.announce.clone(),
            last_error: None,
            servers: f.servers,
        };
        let auto_all = {
            let mut st = self.state.lock().unwrap();
            st.subscriptions.retain(|s| s.id != id);
            // Ручная группа всегда в конце.
            let pos = st
                .subscriptions
                .iter()
                .position(|s| s.id == MANUAL_SUB)
                .unwrap_or(st.subscriptions.len());
            st.subscriptions.insert(pos, sub);
            if st.selected.is_none() {
                repair_selection(&mut st);
            }
            st.selected.as_deref() == Some(Selection::AUTO_ALL)
        };
        self.save();
        self.log(format!("[app] подписка добавлена ({id})"));
        if auto_all {
            let _ = self.restart_if_running().await;
        }
        Ok(id)
    }

    pub fn add_manual(&self, text: &str) -> Result<usize, String> {
        self.writable()?;
        let f = subscription::parse_body(text, MANUAL_SUB);
        f.require_usable()?;
        let added;
        {
            let mut st = self.state.lock().unwrap();
            if !st.subscriptions.iter().any(|s| s.id == MANUAL_SUB) {
                st.subscriptions.push(Subscription {
                    id: MANUAL_SUB.into(),
                    name: "Мои серверы".into(),
                    url: None,
                    info: None,
                    updated_at: now(),
                    update_interval_h: 0,
                    support_url: None,
                    web_page_url: None,
                    announce: None,
                    last_error: None,
                    servers: vec![],
                });
            }
            let sub = st
                .subscriptions
                .iter_mut()
                .find(|s| s.id == MANUAL_SUB)
                .unwrap();
            let before = sub.servers.len();
            for s in f.servers {
                if !sub.servers.iter().any(|x| x.id == s.id) {
                    sub.servers.push(s);
                }
            }
            added = sub.servers.len() - before;
            if st.selected.is_none() {
                repair_selection(&mut st);
            }
        }
        self.save();
        Ok(added)
    }

    async fn update_subscription_inner(&self, id: &str) -> Result<bool, String> {
        let url = {
            let st = self.state.lock().unwrap();
            let sub = st
                .subscriptions
                .iter()
                .find(|s| s.id == id)
                .ok_or("подписка не найдена")?;
            sub.url.clone().ok_or("эту группу нельзя обновить")?
        };
        let res = self.fetch(&url, id, Some(id)).await;
        let mut changed = false;
        {
            let mut st = self.state.lock().unwrap();
            let prev_selected = st.selected.clone();
            let mut next_selected: Option<Option<String>> = None;
            let prev_server_name = st
                .selected
                .as_deref()
                .and_then(|sel| {
                    st.subscriptions
                        .iter()
                        .find(|s| s.id == id)
                        .and_then(|s| s.servers.iter().find(|x| x.id == sel))
                        .map(|x| x.name.clone())
                });
            if let Some(sub) = st.subscriptions.iter_mut().find(|s| s.id == id) {
                match &res {
                    Ok(f) => {
                        // Закреплённые IP и добавленные адреса сохраняются между
                        // обновлениями подписки (сверяем по идентификатору сервера).
                        let mut fresh = f.servers.clone();
                        for s in &mut fresh {
                            if let Some(old) = sub.servers.iter().find(|x| x.id == s.id) {
                                if s.pinned_ip.is_none() {
                                    s.pinned_ip = old.pinned_ip.clone();
                                }
                                s.extra_addresses = old.extra_addresses.clone();
                                // Найденные адреса: свежие перезаписывают, но если
                                // поиск при этом обновлении не удался — старые остаются.
                                if s.auto_addresses.is_empty() {
                                    s.auto_addresses = old.auto_addresses.clone();
                                }
                            }
                        }
                        if sub.servers != fresh {
                            changed = true;
                        }
                        if let Some(t) = &f.title {
                            sub.name = t.clone();
                        }
                        sub.info = f.info.clone();
                        sub.servers = fresh;
                        sub.updated_at = now();
                        if let Some(h) = f.update_interval_h {
                            sub.update_interval_h = h;
                        }
                        sub.support_url = f.support_url.clone().or(sub.support_url.take());
                        sub.web_page_url = f.web_page_url.clone().or(sub.web_page_url.take());
                        sub.announce = f.announce.clone();
                        sub.last_error = None;
                        if let Some(old_name) = prev_server_name {
                            let still_there = prev_selected
                                .as_deref()
                                .map(|sel| sub.servers.iter().any(|x| x.id == sel && x.usable()))
                                .unwrap_or(false);
                            if !still_there {
                                next_selected = Some(
                                    sub.servers
                                        .iter()
                                        .find(|x| x.usable() && x.name == old_name)
                                        .map(|x| x.id.clone())
                                        .or_else(|| default_for_sub(sub)),
                                );
                            }
                        }
                    }
                    Err(e) => sub.last_error = Some(e.clone()),
                }
            }
            if let Some(sel) = next_selected {
                st.selected = sel;
            }
            repair_selection(&mut st);
            if st.selected != prev_selected {
                changed = true;
            }
        }
        self.save();
        res.map(|_| changed)
    }

    // Кнопка в шторке проверяет наличие profile.json. Устаревший профиль нельзя
    // использовать даже после остановки VPN или перезапуска приложения.
    fn invalidate_profile(&self) -> Result<(), String> {
        if PLATFORM == Platform::Android {
            remove_profile_files(&self.paths)?;
        }
        Ok(())
    }

    async fn sync_after_sub_change(self: &Arc<Self>) -> Result<(), String> {
        let running = self.is_running();
        self.invalidate_profile()?;
        if !running {
            return Ok(());
        }
        let paused = self.rt.lock().unwrap().paused;
        if paused || self.state.lock().unwrap().selected.is_none() {
            self.disconnect();
            Ok(())
        } else {
            self.restart_if_running().await
        }
    }

    pub async fn update_subscription(self: &Arc<Self>, id: &str) -> Result<(), String> {
        let changed = self.update_subscription_inner(id).await?;
        if changed {
            self.sync_after_sub_change().await?;
        }
        Ok(())
    }

    /// Автообновление подписок: при запуске приложения и затем раз в час
    /// проверяет интервал `update_interval_h` каждой подписки.
    pub async fn update_due(self: &Arc<Self>) {
        let due: Vec<String> = {
            let st = self.state.lock().unwrap();
            let t = now();
            st.subscriptions
                .iter()
                .filter(|s| s.url.is_some() && s.update_interval_h > 0)
                .filter(|s| t.saturating_sub(s.updated_at) >= (s.update_interval_h as u64) * 3600)
                .map(|s| s.id.clone())
                .collect()
        };
        let mut any_changed = false;
        for id in due {
            match self.update_subscription_inner(&id).await {
                Ok(changed) => {
                    any_changed |= changed;
                    self.log(format!("[app] подписка {id} обновлена автоматически"));
                }
                Err(e) => self.log(format!("[app] автообновление подписки {id}: {e}")),
            }
        }
        if any_changed {
            if let Err(e) = self.sync_after_sub_change().await {
                self.log(format!("[app] ошибка применения обновления: {e}"));
            }
        }
    }

    pub async fn update_all(self: &Arc<Self>) -> Vec<String> {
        let ids: Vec<String> = {
            let st = self.state.lock().unwrap();
            st.subscriptions
                .iter()
                .filter(|s| s.url.is_some())
                .map(|s| s.id.clone())
                .collect()
        };
        let mut errors = vec![];
        let mut any_changed = false;
        for id in ids {
            match self.update_subscription_inner(&id).await {
                Ok(changed) => any_changed |= changed,
                Err(e) => errors.push(e),
            }
        }
        if any_changed {
            if let Err(e) = self.sync_after_sub_change().await {
                errors.push(e);
            }
        }
        errors
    }

    pub async fn remove_subscription(self: &Arc<Self>, id: &str) -> Result<(), String> {
        self.remove_entry(id, false).await
    }

    pub async fn remove_server(self: &Arc<Self>, id: &str) -> Result<(), String> {
        self.remove_entry(id, true).await
    }

    async fn remove_entry(self: &Arc<Self>, id: &str, manual: bool) -> Result<(), String> {
        self.writable()?;
        let (running, stop) = {
            // Не даём параллельному connect снять копию старого списка.
            let mut rt = self.rt.lock().unwrap();
            if rt.busy {
                return Err("подождите, идёт подключение".into());
            }
            self.reap(&mut rt);
            let mut st = self.state.lock().unwrap();
            // Даже если удалена другая подписка, её серверы могут входить
            // в «Автовыбор+» или индивидуальные правила.
            let selected = st.selected.as_deref().and_then(|sel| find_selection(&st.subscriptions, sel));
            let active = match selected {
                Some(Picked::Server(sub, s)) => if manual { s.id == id } else { sub.id == id },
                Some(Picked::Auto(sub)) => !manual && sub.id == id,
                _ => false,
            };
            if manual {
                let sub = st.subscriptions.iter_mut().find(|s| s.id == MANUAL_SUB)
                    .ok_or("группа не найдена")?;
                let index = sub.servers.iter().position(|s| s.id == id).ok_or("сервер не найден")?;
                self.invalidate_profile()?;
                sub.servers.remove(index);
            } else {
                let index = st.subscriptions.iter().position(|s| s.id == id).ok_or("подписка не найдена")?;
                self.invalidate_profile()?;
                st.subscriptions.remove(index);
            }
            repair_selection(&mut st);
            (Self::live(&rt), active || st.selected.is_none() || rt.paused)
        };
        self.save();
        if running {
            if stop {
                self.disconnect();
            } else {
                self.restart_if_running().await?;
            }
        }
        Ok(())
    }

    pub fn rename_subscription(&self, id: &str, name: &str) {
        {
            let mut st = self.state.lock().unwrap();
            if let Some(s) = st.subscriptions.iter_mut().find(|s| s.id == id) {
                s.name = name.trim().chars().take(80).collect();
            }
        }
        self.save();
    }

    // -----------------------------------------------------------------------
    // Подключение
    // -----------------------------------------------------------------------

    /// Подключение работает (ядро запущено или VPN Android включён).
    fn live(rt: &Rt) -> bool {
        rt.child.is_some() || rt.vpn_on
    }

    pub fn is_running(&self) -> bool {
        let mut rt = self.rt.lock().unwrap();
        self.reap(&mut rt);
        Self::live(&rt)
    }

    /// Проверяет, не упало ли ядро (на Android — сверяется с VPN-сервисом).
    fn reap(&self, rt: &mut Rt) {
        if PLATFORM == Platform::Android {
            self.reap_android(rt);
            return;
        }
        let dead = |c: &mut Option<Child>| match c.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(Some(_))),
            None => false,
        };
        let sb_dead = dead(&mut rt.child);
        let xr_dead = dead(&mut rt.xray);
        if !(sb_dead || xr_dead) {
            return;
        }
        for mut c in [rt.child.take(), rt.xray.take()].into_iter().flatten() {
            crate::procs::stop_child(&mut c, Duration::from_secs(3));
        }
        rt.active_sub = None;
        rt.gen += 1;
        if rt.sysproxy_on {
            self.restore_sysproxy(rt);
        }
        let tail = self.last_error_line();
        let reason = format!(
            "ядро {} завершилось{}",
            if xr_dead { "Xray" } else { "sing-box" },
            tail.map(|t| format!(": {t}")).unwrap_or_default()
        );
        rt.last_error = Some(reason);
    }

    /// Android: VPN-сервис живёт сам по себе — его можно включить плиткой в шторке,
    /// поставить на паузу или отключить из уведомления.
    fn reap_android(&self, rt: &mut Rt) {
        if rt.busy {
            return;
        }
        let vs = tauri_plugin_tunnelka_vpn::state();
        rt.sharing_port = if vs.running { vs.sharing_port } else { 0 };
        if vs.active() {
            rt.paused = vs.state == "paused";
            if !rt.vpn_on {
                // VPN включили без приложения — берём параметры из профиля.
                if let Some(p) = self.read_profile() {
                    rt.vpn_on = true;
                    rt.run = p.runtime;
                    rt.groups = p.groups;
                    rt.tags = p.tags.into_iter().collect();
                    rt.domestic = p.domestic;
                    rt.autos = p.autos;
                    rt.active_sub = Some(p.active_sub);
                    rt.mode = Mode::Tun;
                    rt.last_error = None;
                    rt.gen += 1;
                }
            }
            if vs.started_at > 0 {
                rt.started_at = vs.started_at;
            }
        } else if rt.vpn_on {
            rt.vpn_on = false;
            rt.paused = false;
            rt.active_sub = None;
            rt.started_at = 0;
            rt.gen += 1;
            // Без ошибки — значит, VPN отключили кнопкой в уведомлении или плиткой.
            rt.last_error = vs.error;
        }
    }

    fn read_profile(&self) -> Option<VpnProfile> {
        std::fs::read_to_string(self.profile_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    fn last_error_line(&self) -> Option<String> {
        let logs = self.logs();
        logs.iter()
            .rev()
            .take(40)
            .find(|l| {
                let low = l.to_lowercase();
                low.contains("fatal") || low.contains("error") || low.contains("failed")
            })
            .cloned()
    }

    fn selected_name(st: &Persisted) -> Option<(String, Option<String>)> {
        st.selected
            .as_ref()
            .and_then(|s| find_selection(&st.subscriptions, s))
            .map(|p| match p {
                Picked::Server(_, srv) => (srv.name.clone(), Some(srv.protocol.clone())),
                Picked::Auto(sub) => (format!("Автовыбор · {}", sub.name), None),
                Picked::All => ("Автовыбор+".to_string(), None),
            })
    }

    /// Выбранный конкретный сервер (не автовыбор).
    fn selected_server(st: &Persisted) -> Option<Server> {
        match st.selected.as_deref().and_then(|s| find_selection(&st.subscriptions, s)) {
            Some(Picked::Server(_, s)) => Some(s.clone()),
            _ => None,
        }
    }

    /// Что наблюдать VPN-сервису Android: выбранный тег, ступени замены и
    /// названия серверов для уведомления.
    fn monitor_plan(st: &Persisted) -> (String, Vec<Vec<String>>, HashMap<String, String>) {
        let mut names = HashMap::new();
        let mut cands = vec![];
        for sub in &st.subscriptions {
            for s in sub.servers.iter().filter(|s| s.usable()) {
                names.entry(s.id.clone()).or_insert_with(|| s.name.clone());
                cands.push(Candidate { sub_id: &sub.id, server: s });
            }
        }
        match st.selected.as_deref().and_then(|s| find_selection(&st.subscriptions, s)) {
            Some(Picked::All) => (TAG_AUTO.to_string(), vec![], names),
            Some(Picked::Auto(sub)) => (auto_tag(&sub.id), vec![], names),
            Some(Picked::Server(sub, s)) => {
                let tiers = failover::tiers(s, &sub.id, &cands, &st.settings.switch_order);
                (s.id.clone(), tiers, names)
            }
            None => (String::new(), vec![], names),
        }
    }

    /// Android: VPN-сервис сам следит за связью и при сбое меняет сервер.
    /// Приложение узнаёт об этом из файла monitor.json.
    fn sync_monitor(&self) {
        if PLATFORM != Platform::Android {
            return;
        }
        let Ok(text) = std::fs::read_to_string(self.paths.vpn_dir.join("monitor.json")) else { return };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return };
        let at = v["at"].as_u64().unwrap_or(0);
        {
            let mut rt = self.rt.lock().unwrap();
            if at <= rt.monitor_at || at / 1000 + 5 < rt.started_at {
                return;
            }
            rt.monitor_at = at;
            if let Some(n) = v["notice"].as_str().filter(|n| !n.is_empty()) {
                rt.notice = Some(n.to_string());
                rt.health_notice = true;
                self.log(format!("[vpn] {n}"));
            } else if v["clear"].as_bool() == Some(true) && rt.health_notice {
                // Сервис снова получил ответ от сервера: предупреждение устарело.
                rt.notice = None;
                rt.health_notice = false;
            }
            if v["switched"].as_bool() == Some(true) {
                rt.exit = None;
            }
        }
        if let Some(sel) = v["selected"].as_str().filter(|s| !s.is_empty()) {
            let changed = {
                let mut st = self.state.lock().unwrap();
                let known = st.subscriptions.iter().any(|sub| sub.servers.iter().any(|x| x.id == sel));
                if known && st.selected.as_deref() != Some(sel) {
                    st.selected = Some(sel.to_string());
                    true
                } else {
                    false
                }
            };
            if changed {
                self.save();
            }
        }
    }

    pub fn status(&self) -> Status {
        self.sync_monitor();
        let (settings, selected, subs_name) = {
            let st = self.state.lock().unwrap();
            (st.settings.clone(), st.selected.clone(), Self::selected_name(&st))
        };
        let mut rt = self.rt.lock().unwrap();
        self.reap(&mut rt);
        let running = Self::live(&rt);
        let snapshot = PLATFORM == Platform::Windows && killswitch::has_snapshot(&self.paths.data);
        let activation_failed = rt.kill_switch_failed;
        let mut result = Status {
            platform: if PLATFORM == Platform::Android { "android" } else { "windows" },
            running,
            busy: rt.busy,
            mode: if running { rt.mode } else { settings.mode },
            started_at: rt.started_at,
            selected,
            selected_name: subs_name.as_ref().map(|n| n.0.clone()),
            selected_protocol: subs_name.and_then(|n| n.1),
            active_sub: rt.active_sub.clone(),
            last_error: self.load_error.clone().or_else(|| rt.last_error.clone()),
            notice: rt.notice.clone(),
            core_found: self.paths.singbox.exists(),
            xray_found: self.paths.xray.exists(),
            mixed_port: if running && rt.mode == Mode::Proxy { rt.run.mixed_port } else { 0 },
            kill_switch_requested: PLATFORM == Platform::Windows && settings.kill_switch,
            kill_switch_status: killswitch::Protection::Off,
            kill_switch_can_restore: snapshot,
            domestic: running && rt.domestic,
            sharing_port: if running && !rt.paused { rt.sharing_port } else { 0 },
            paused: running && rt.paused,
            checking: running && rt.checking,
            exit_ip: rt.exit.as_ref().filter(|_| running && !rt.paused).map(|e| e.0.clone()),
            exit_place: rt.exit.as_ref().filter(|_| running && !rt.paused).map(|e| e.1.clone()),
        };
        drop(rt);
        result.kill_switch_status = killswitch::protection(
            snapshot, result.kill_switch_requested && (running || result.busy), result.busy, activation_failed,
        );
        result
    }

    pub async fn connect(self: &Arc<Self>) -> Result<Status, String> {
        {
            let mut rt = self.rt.lock().unwrap();
            if rt.busy {
                return Err("подождите, идёт подключение".into());
            }
            rt.busy = true;
            rt.notice = None;
            rt.checking = false;
        }
        let settings = self.settings();
        let mode = if PLATFORM == Platform::Android { Mode::Tun } else { settings.mode };
        let res = self.connect_inner(mode).await;
        if res.is_err() {
            self.stop_process();
        }
        let gen = {
            let mut rt = self.rt.lock().unwrap();
            rt.busy = false;
            if let Err(e) = &res {
                rt.last_error = Some(e.clone());
            }
            rt.gen
        };
        // Проверка идёт уже после подключения, в фоне: отвечает ли сервер и
        // (в режиме TUN на Windows) есть ли через туннель интернет.
        let _ = settings;
        if res.is_ok() {
            self.rt.lock().unwrap().checking = true;
            let me = self.clone();
            tauri::async_runtime::spawn(async move { me.health_watch(gen).await });
        }
        res.map(|_| self.status())
    }

    fn spawn(&self, exe: &PathBuf, args: &[&std::ffi::OsStr], prefix: &'static str) -> Result<Child, String> {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .current_dir(&self.paths.data)
            .env("XRAY_LOCATION_ASSET", &self.paths.ruleset_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        }
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("не удалось запустить {name}: {e}"))?;
        if let Some(out) = child.stdout.take() {
            pipe_logs(out, self.logs.clone(), prefix);
        }
        if let Some(err) = child.stderr.take() {
            pipe_logs(err, self.logs.clone(), prefix);
        }
        Ok(child)
    }

    async fn connect_inner(&self, mode: Mode) -> Result<(), String> {
        if !self.paths.singbox.exists() {
            return Err(format!(
                "не найдено ядро sing-box: {}",
                self.paths.singbox.display()
            ));
        }
        let android = PLATFORM == Platform::Android;
        // Если уже запущено — перезапускаем с новой конфигурацией. На Android
        // VPN-сервис перезапускается сам по команде запуска, без разрыва VPN.
        // Kill switch при этом не снимаем, чтобы не было утечки между запусками.
        if !android {
            self.stop_process();
        }

        let (config, sub_id, settings, run, server_name) = {
            let st = self.state.lock().unwrap();
            let sel = st
                .selected
                .clone()
                .ok_or("выберите сервер или подписку")?;
            let picked =
                find_selection(&st.subscriptions, &sel).ok_or("выбранный сервер не найден")?;
            let (sub_id, default) = match picked {
                Picked::Server(sub, s) => {
                    if !s.usable() {
                        return Err(format!(
                            "сервер не поддерживается: {}",
                            s.error.clone().unwrap_or_default()
                        ));
                    }
                    (sub.id.clone(), s.id.clone())
                }
                Picked::Auto(sub) => (sub.id.clone(), auto_tag(&sub.id)),
                Picked::All => (String::new(), TAG_AUTO.to_string()),
            };
            // В конфиг попадают серверы всех подписок: тогда переключение между
            // ними, автовыбор по всем подпискам и проверка пинга работают без
            // переподключения.
            let mut seen = std::collections::HashSet::new();
            let servers: Vec<&Server> = st
                .subscriptions
                .iter()
                .flat_map(|s| s.servers.iter())
                .filter(|s| s.usable() && seen.insert(s.id.clone()))
                .collect();
            let autos: Vec<(String, Vec<String>)> = st
                .subscriptions
                .iter()
                .map(|sub| {
                    let ids = sub.servers.iter().filter(|s| s.usable()).map(|s| s.id.clone()).collect();
                    (auto_tag(&sub.id), ids)
                })
                .collect();
            // Для системного прокси вместо случайного порта можно выбрать постоянный.
            let n_xray = if self.paths.xray.exists() {
                singbox::xray_count(&servers, &st.settings)
            } else {
                0
            };
            let mut ports = free_ports(2 + n_xray)?;
            let clash_port = ports.remove(0);
            let random_mixed = ports.remove(0);
            // Loopback-прокси открывается и в режиме TUN (sing-box добавит
            // mixed-in): через него check_exit() определяет IP выхода. В include-
            // режиме сам tunnelka.exe не входит в список приложений — без этого
            // запрос ушёл бы мимо VPN и IP сервера не определился бы.
            let (mixed_port, mixed_auth) = mixed_listener(PLATFORM, mode, st.settings.mixed_port, random_mixed);
            let run = Runtime {
                mixed_port,
                mixed_auth,
                clash_port,
                secret: random_token(),
                socks_user: random_token()[..10].to_string(),
                socks_pass: random_token(),
                xray_ports: ports,
            };
            let xray_name = self.paths.xray.exists().then_some(XRAY_EXE);
            let built = singbox::build(&BuildInput {
                settings: &st.settings,
                servers,
                autos,
                default,
                ruleset_dir: Some(&self.paths.ruleset_dir),
                xray_process: xray_name,
                mode,
                platform: PLATFORM,
                runtime: &run,
            })?;
            let name = Self::selected_name(&st).map(|n| n.0).unwrap_or_default();
            (built, sub_id, st.settings.clone(), run, name)
        };
        {
            let mut rt = self.rt.lock().unwrap();
            rt.tags = config.tags.iter().cloned().collect();
            rt.domestic = config.domestic;
            rt.autos = config.autos.clone();
            rt.groups = config.groups.clone();
        }
        if config.domestic {
            self.log("[app] российский сервер: правило «Российские сайты напрямую» отключено");
        }

        if android {
            return self.start_android(config, sub_id, settings, run, server_name).await;
        }

        // Kill switch включается параллельно с запуском ядер (PowerShell долго
        // стартует). Ошибка не прерывает VPN, статус защиты показываем отдельно.
        self.rt.lock().unwrap().kill_switch_failed = false;
        let ks_task = if settings.kill_switch {
            if killswitch::has_snapshot(&self.paths.data) {
                None
            } else {
                let mut programs = vec![self.paths.singbox.clone(), self.paths.xray.clone()];
                if let Ok(me) = std::env::current_exe() {
                    programs.push(me);
                }
                let data = self.paths.data.clone();
                Some(tauri::async_runtime::spawn_blocking(move || {
                    killswitch::enable(&data, &programs, &[singbox::TUN_ADDR4, singbox::TUN_ADDR6])
                }))
            }
        } else {
            if killswitch::has_snapshot(&self.paths.data) {
                if let Err(e) = killswitch::disable(&self.paths.data) {
                    self.log(format!("[app] kill switch: {e}"));
                }
            }
            None
        };

        let started = self.start_cores(&config, mode, &run).await;
        let started = match started {
            Ok(()) => match ks_task {
                Some(t) => match t.await.map_err(|e| e.to_string()).and_then(|r| r) {
                    Ok(off) if !off.is_empty() => {
                        self.log(format!(
                            "[app] брандмауэр Windows выключен для профилей: {} — kill switch там не сработает",
                            off.join(", ")
                        ));
                        Ok(())
                    }
                    Ok(_) => {
                        self.log("[app] kill switch включён");
                        Ok(())
                    }
                    Err(e) => {
                        // Без kill switch VPN всё равно работает — не оставляем
                        // пользователя совсем без интернета, а сообщаем, что не так.
                        self.log(format!("[app] kill switch не включился: {e}"));
                        self.rt.lock().unwrap().kill_switch_failed = true;
                        Ok(())
                    }
                },
                None => Ok(()),
            },
            Err(e) => {
                if let Some(t) = ks_task {
                    let _ = t.await;
                }
                Err(e)
            }
        };
        started?;

        {
            let mut rt = self.rt.lock().unwrap();
            rt.started_at = now();
            rt.active_sub = Some(sub_id);
            rt.last_error = None;
            rt.mode = mode;
            rt.run = run.clone();
            rt.gen += 1;
        }
        if mode == Mode::Proxy {
            sysproxy::set(run.mixed_port)?;
            self.rt.lock().unwrap().sysproxy_on = true;
        }
        self.log("[app] подключено");
        Ok(())
    }

    /// Windows: запускает Xray (если нужен) и sing-box и ждёт, пока ядро ответит.
    async fn start_cores(&self, config: &singbox::Built, mode: Mode, run: &Runtime) -> Result<(), String> {
        // Все конфиги записываем до запуска первого процесса.
        write_private(&self.paths.config, &config.singbox)?;
        // Сначала Xray: sing-box будет подключаться к его SOCKS-входам.
        let xray_child = match &config.xray {
            Some(xcfg) => {
                write_private(&self.paths.xray_config, xcfg)?;
                self.log(format!(
                    "[app] запуск Xray: {} сервер(ов)",
                    xcfg["inbounds"].as_array().map(|a| a.len()).unwrap_or(0)
                ));
                let c = self.paths.xray_config.clone();
                Some(self.spawn(
                    &self.paths.xray,
                    &["run".as_ref(), "-c".as_ref(), c.as_os_str()],
                    "[xray] ",
                )?)
            }
            None => None,
        };
        self.log(format!(
            "[app] запуск ядра, режим: {}",
            if mode == Mode::Tun { "TUN" } else { "системный прокси" }
        ));
        let cfg_path = self.paths.config.clone();
        let data = self.paths.data.clone();
        let child = self.spawn(
            &self.paths.singbox,
            &[
                "run".as_ref(),
                "-c".as_ref(),
                cfg_path.as_os_str(),
                "-D".as_ref(),
                data.as_os_str(),
                "--disable-color".as_ref(),
            ],
            "",
        );
        let child = match child {
            Ok(c) => c,
            Err(e) => {
                if let Some(mut x) = xray_child {
                    crate::procs::stop_child(&mut x, Duration::from_millis(800));
                }
                return Err(e);
            }
        };
        let clash = {
            let mut rt = self.rt.lock().unwrap();
            rt.child = Some(child);
            rt.xray = xray_child;
            rt.last_error = None;
            rt.run = run.clone();
            rt.groups = config.groups.clone();
            (format!("http://127.0.0.1:{}", rt.run.clash_port), rt.run.secret.clone())
        };

        let xray_port = config.xray.as_ref().and_then(|_| run.xray_ports.first().copied());
        // Ждём, пока оба ядра поднимутся (обычно доли секунды), вместо фиксированной паузы.
        let ready = self.wait_ready(&clash.0, &clash.1, xray_port).await;
        // Ядра уже прочитали конфиги — удаляем файлы с паролями сразу, без фонового таймера,
        // который при быстром переподключении мог бы стереть конфиг следующего запуска.
        let _ = std::fs::remove_file(&self.paths.config);
        let _ = std::fs::remove_file(&self.paths.xray_config);
        if !ready {
            let err = self
                .rt
                .lock()
                .unwrap()
                .last_error
                .clone()
                .or_else(|| self.last_error_line())
                .unwrap_or_else(|| "ядро не ответило за 10 секунд".into());
            let hint = if mode == Mode::Tun && err.to_lowercase().contains("access is denied") {
                " — для режима TUN запустите приложение от имени администратора"
            } else {
                ""
            };
            return Err(format!("{err}{hint}"));
        }
        if mode == Mode::Tun {
            // Windows ещё настраивает маршруты нового адаптера.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Ok(())
    }

    /// Ждёт ответа Clash API sing-box и (если запущен Xray) его локального порта.
    async fn wait_ready(&self, base: &str, secret: &str, xray_port: Option<u16>) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if !self.is_running() {
                return false;
            }
            let sb_ok = self
                .http
                .get(format!("{base}/version"))
                .bearer_auth(secret)
                .timeout(Duration::from_millis(500))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false);
            if !sb_ok {
                continue;
            }
            let xr_ok = match xray_port {
                Some(port) => tokio::time::timeout(
                    Duration::from_millis(300),
                    tokio::net::TcpStream::connect(("127.0.0.1", port)),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false),
                None => true,
            };
            if xr_ok {
                return true;
            }
        }
        false
    }

    /// Android: сохраняет конфиги и профиль и запускает VPN-сервис, который
    /// сам запускает ядра. Повторный запуск перезапускает подключение.
    async fn start_android(
        &self,
        config: singbox::Built,
        sub_id: String,
        settings: Settings,
        run: Runtime,
        server_name: String,
    ) -> Result<(), String> {
        let dir = self.paths.vpn_dir.clone();
        // Выбор сервера из настроек важнее запомненного ядром.
        let _ = std::fs::remove_file(dir.join("cache.db"));
        let mut processes = vec![];
        let _ = std::fs::remove_file(&self.paths.xray_config);
        if let Some(xcfg) = &config.xray {
            write_private(&self.paths.xray_config, xcfg)?;
            processes.push(ProcSpec {
                name: "Xray".into(),
                exe: self.paths.xray.to_string_lossy().into_owned(),
                args: vec!["run".into(), "-c".into(), self.paths.xray_config.to_string_lossy().into_owned()],
            });
        }
        write_private(&self.paths.config, &config.singbox)?;
        processes.push(ProcSpec {
            name: "sing-box".into(),
            exe: self.paths.singbox.to_string_lossy().into_owned(),
            args: vec![
                "run".into(),
                "-c".into(),
                self.paths.config.to_string_lossy().into_owned(),
                "-D".into(),
                dir.to_string_lossy().into_owned(),
                "--disable-color".into(),
            ],
        });
        let split = &settings.split;
        let (selected, fallback, names) = Self::monitor_plan(&self.state.lock().unwrap());
        let _ = std::fs::remove_file(dir.join("monitor.json"));
        let profile = VpnProfile {
            session: "Tunnelka".into(),
            server: server_name,
            notify: settings.notification,
            socks_port: run.mixed_port,
            socks_user: run.socks_user.clone(),
            socks_pass: run.socks_pass.clone(),
            app_mode: match split.app_mode {
                AppMode::Off => "off",
                AppMode::Include => "include",
                AppMode::Exclude => "exclude",
            }
            .into(),
            apps: split.active_apps().to_vec(),
            app_routes: split.app_routes.clone(),
            work_dir: dir.to_string_lossy().into_owned(),
            log: self.core_log().to_string_lossy().into_owned(),
            env: HashMap::from([(
                "XRAY_LOCATION_ASSET".to_string(),
                self.paths.ruleset_dir.to_string_lossy().into_owned(),
            )]),
            processes,
            runtime: run.clone(),
            active_sub: sub_id.clone(),
            groups: config.groups.clone(),
            selected,
            auto_switch: settings.auto_switch,
            fallback,
            names,
            tags: config.tags.clone(),
            domestic: config.domestic,
            autos: config.autos.clone(),
            domestic_ids: self.domestic_ids(),
        };
        let path = self.profile_path();
        write_private(&path, &serde_json::to_value(&profile).map_err(|e| e.to_string())?)?;
        self.log(format!(
            "[app] запуск VPN{}",
            if config.xray.is_some() { " (sing-box + Xray)" } else { "" }
        ));
        {
            let mut rt = self.rt.lock().unwrap();
            rt.run = run;
            rt.groups = config.groups.clone();
            rt.mode = Mode::Tun;
        }
        let args = tauri_plugin_tunnelka_vpn::StartArgs {
            profile: path.to_string_lossy().into_owned(),
            notify: settings.notification,
        };
        tauri::async_runtime::spawn_blocking(move || tauri_plugin_tunnelka_vpn::start(args))
            .await
            .map_err(|e| e.to_string())??;
        {
            let mut rt = self.rt.lock().unwrap();
            rt.vpn_on = true;
            rt.paused = false;
            rt.started_at = now();
            rt.active_sub = Some(sub_id);
            rt.last_error = None;
            rt.gen += 1;
        }
        self.log("[app] подключено");
        Ok(())
    }

    /// Android: обновляет поля профиля работающего VPN (название сервера в
    /// уведомлении, показ уведомления).
    fn refresh_profile(&self) {
        if PLATFORM != Platform::Android || !self.is_running() {
            return;
        }
        let Some(mut p) = self.read_profile() else { return };
        {
            let st = self.state.lock().unwrap();
            p.server = Self::selected_name(&st).map(|n| n.0).unwrap_or_default();
            p.notify = st.settings.notification;
            p.auto_switch = st.settings.auto_switch;
            let (selected, fallback, names) = Self::monitor_plan(&st);
            p.selected = selected;
            p.fallback = fallback;
            p.names = names;
        }
        if let Ok(v) = serde_json::to_value(&p) {
            if write_private(&self.profile_path(), &v).is_ok() {
                let _ = tauri_plugin_tunnelka_vpn::refresh();
            }
        }
    }

    /// Фоновая проверка после подключения, затем постоянное наблюдение за
    /// связью. Если выбранный сервер не отвечает: у автовыбора — перепроверка
    /// группы, у сервера с вариантами — выбор рабочего варианта, иначе (если
    /// включено «auto_switch») — переход на похожий рабочий сервер. Если в
    /// режиме TUN на Windows сервер работает, а интернета нет — включает
    /// системный прокси (настройка «tun_fallback»).
    async fn health_watch(self: Arc<Self>, gen: u64) {
        let done = |me: &Self| {
            let mut rt = me.rt.lock().unwrap();
            if rt.gen == gen { rt.checking = false; }
        };

        // Автовыбор: приложение само проверяет серверы группы; первый ответивший
        // включается сразу. Плановая проверка позже сравнит задержки.
        // Сервер с автовыбором внутри: сразу выбираем в нём лучший рабочий вариант.
        let mut ok = if let Some(tag) = self.selected_auto_tag() {
            match self.pick_auto(&tag, true, gen).await {
                Some(p) => {
                    self.auto_picked(&p);
                    true
                }
                None => false,
            }
        } else {
            match self.selected_group() {
                Some(g) => self.tune_group(&g, gen).await,
                None => false,
            }
        };
        if !ok && self.same_gen(gen) {
            ok = self.server_alive(gen).await;
        }
        if !self.same_gen(gen) {
            done(&self);
            return;
        }
        if !ok {
            self.log("[app] сервер не отвечает");
            if PLATFORM == Platform::Windows && killswitch::has_snapshot(&self.paths.data) {
                // На случай, если мешает брандмауэр: его состояние — в журнал.
                // Блокировку при этом не трогаем.
                for l in tauri::async_runtime::spawn_blocking(killswitch::diagnose).await.unwrap_or_default() {
                    self.log(format!("[ks] {l}"));
                }
            }
            if self.recover(gen, true).await && self.same_gen(gen) {
                done(&self);
                self.check_exit().await;
            } else if PLATFORM == Platform::Android {
                done(&self);
                self.watch_notice(gen).await;
            }
        } else {
            done(&self);
            let settings = self.settings();
            let tun = PLATFORM != Platform::Android && self.rt.lock().unwrap().mode == Mode::Tun;
            if tun && settings.tun_fallback && settings.split.app_routes.is_empty()
                && !self.internet_works().await && self.same_gen(gen)
            {
                self.log("[app] в режиме TUN нет интернета — переключаюсь на системный прокси");
                if let Some(new_gen) = self.fallback_to_proxy().await {
                    let me = self.clone();
                    tauri::async_runtime::spawn(async move {
                        me.check_exit().await;
                        me.monitor(new_gen).await;
                    });
                }
                return;
            }
            if self.same_gen(gen) {
                self.check_exit().await;
            }
        }
        done(&self);
        // На Android за связью следит VPN-сервис: он работает и без приложения.
        if PLATFORM != Platform::Android {
            self.monitor(gen).await;
        }
    }

    /// Подключение то же, что при запуске проверки, и работает.
    fn same_gen(&self, gen: u64) -> bool {
        let rt = self.rt.lock().unwrap();
        rt.gen == gen && Self::live(&rt) && !rt.busy && !rt.paused
    }

    /// Переход из режима TUN на системный прокси. Возвращает номер нового подключения.
    async fn fallback_to_proxy(&self) -> Option<u64> {
        {
            let mut rt = self.rt.lock().unwrap();
            if rt.busy {
                rt.checking = false;
                return None;
            }
            rt.busy = true;
        }
        let res = self.connect_inner(Mode::Proxy).await;
        if res.is_err() {
            self.stop_process();
        }
        let mut rt = self.rt.lock().unwrap();
        rt.busy = false;
        rt.checking = false;
        match res {
            Ok(()) => {
                rt.notice = Some(
                    "В режиме TUN не было интернета (такое бывает у некоторых провайдеров) — включён системный прокси. В этом режиме браузер может показать сайтам ваш настоящий IP через WebRTC".into(),
                );
                Some(rt.gen)
            }
            Err(e) => {
                rt.last_error = Some(e);
                None
            }
        }
    }

    /// Постоянное наблюдение (Windows): раз в 30 секунд проверяет, что через
    /// выбранный сервер есть интернет. Если сервер перестал отвечать, а у самого
    /// компьютера интернет есть — восстанавливает связь (см. `recover`).
    async fn monitor(&self, gen: u64) {
        let mut offline_logged = false;
        let mut round: u32 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            round += 1;
            {
                let rt = self.rt.lock().unwrap();
                if rt.gen != gen || !Self::live(&rt) {
                    return;
                }
                if rt.busy || rt.paused {
                    continue;
                }
            }
            if self.server_delay(TAG_PROXY).await.is_some() {
                offline_logged = false;
                self.clear_health_notice();
                // Автовыбор раз в 10 минут перепроверяет серверы и переходит на
                // заметно более быстрый (текущее соединение не рвётся без нужды).
                if round % 20 == 0 {
                    if let Some(tag) = self.selected_auto_tag() {
                        if let Some(p) = self.pick_auto(&tag, false, gen).await {
                            self.auto_picked(&p);
                        }
                    }
                }
                continue;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            if !self.same_gen(gen) {
                continue;
            }
            if self.server_delay(TAG_PROXY).await.is_some() {
                self.clear_health_notice();
                continue;
            }
            // Если пропал интернет у самого компьютера, менять сервер бесполезно.
            if !self.own_internet().await {
                if !offline_logged {
                    self.log("[app] нет интернета у компьютера — жду, когда появится");
                    offline_logged = true;
                }
                continue;
            }
            offline_logged = false;
            self.log("[app] сервер перестал отвечать");
            if self.recover(gen, false).await {
                if self.same_gen(gen) { self.check_exit().await; }
            } else {
                // Ничего не нашлось — следующая попытка не сразу.
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
    }

    /// Есть ли интернет у самого устройства (мимо VPN).
    async fn own_internet(&self) -> bool {
        let bypass = {
            let rt = self.rt.lock().unwrap();
            PLATFORM == Platform::Windows && rt.mode == Mode::Tun
        };
        let targets = ["77.88.8.8:53", "1.1.1.1:443", "8.8.8.8:443"];
        let checks = targets.iter().map(|t| {
            let addr: std::net::SocketAddr = t.parse().unwrap();
            tauri::async_runtime::spawn_blocking(move || {
                crate::netbind::connect_ms(addr, bypass, Duration::from_secs(3)).is_some()
            })
        });
        join_all(checks).await.into_iter().any(|r| r.unwrap_or(false))
    }

    /// Тег группы автовыбора, если выбран автовыбор.
    fn selected_auto_tag(&self) -> Option<String> {
        let sel = self.state.lock().unwrap().selected.clone()?;
        match Selection::parse(&sel) {
            Selection::AutoAll => Some(TAG_AUTO.to_string()),
            Selection::Auto(sub) => Some(auto_tag(&sub)),
            Selection::Server(_) => None,
        }
    }

    /// Российские серверы во всех подписках.
    fn domestic_ids(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.subscriptions
            .iter()
            .flat_map(|s| s.servers.iter())
            .filter(|s| s.is_domestic())
            .map(|s| s.id.clone())
            .collect()
    }

    /// Убирает предупреждение о сбое связи, когда связь вернулась.
    fn clear_health_notice(&self) {
        let mut rt = self.rt.lock().unwrap();
        if rt.health_notice {
            rt.notice = None;
            rt.health_notice = false;
        }
    }

    async fn first_live(&self, ids: Vec<String>, groups: &HashMap<String, Vec<String>>, gen: u64)
        -> Option<(String, i64, Option<String>)>
    {
        use futures::stream::{self, StreamExt};
        let (base, secret) = self.clash_base();
        let candidates: Vec<(String, String)> = ids
            .into_iter()
            .flat_map(|id| {
                let parts = groups.get(&id).cloned().unwrap_or_else(|| vec![id.clone()]);
                parts.into_iter().map(move |part| (id.clone(), part))
            })
            .collect();
        // Два быстрых прохода: сначала основной адрес по всем кандидатам параллельно,
        // запасной — только если основной ни у кого не ответил. Так мёртвые серверы
        // не задерживают подбор двойным таймаутом.
        for test_url in [URL_TEST, URL_TEST_ALT] {
            if !self.same_gen(gen) {
                return None;
            }
            let probes = stream::iter(candidates.iter().cloned())
                .map(|(id, part)| {
                    let (base, secret) = (&base, &secret);
                    async move {
                        let ms = proxy_delay_url(&self.http, base, secret, &part, 2500, test_url).await?;
                        Some((id.clone(), ms, (part != id).then_some(part)))
                    }
                })
                .buffer_unordered(24);
            futures::pin_mut!(probes);
            while self.same_gen(gen) {
                match probes.next().await {
                    Some(Some(result)) => return self.same_gen(gen).then_some(result),
                    Some(None) => continue,
                    None => break,
                }
            }
        }
        None
    }

    /// При подключении берём первый ответ, при плановой проверке сравниваем задержки.
    /// Российские серверы проверяем после зарубежных.
    async fn pick_auto(&self, tag: &str, eager: bool, gen: u64) -> Option<(String, i64, bool)> {
        use futures::stream::{self, StreamExt};
        let (members, groups) = {
            let rt = self.rt.lock().unwrap();
            (rt.autos.get(tag).cloned()?, rt.groups.clone())
        };
        let domestic: std::collections::HashSet<String> = self.domestic_ids().into_iter().collect();
        let (foreign, dom): (Vec<String>, Vec<String>) = members.into_iter().partition(|id| !domestic.contains(id));
        let (base, secret) = self.clash_base();
        let current = if eager { None } else { self.server_delay(TAG_PROXY).await };
        let apply = |id: String, part: Option<String>| {
            let (groups, tag) = (&groups, tag);
            async move {
                if let (Some(part), true) = (part, groups.contains_key(&id)) {
                    if self.clash_put(&id, &part).await.is_err() { return false; }
                }
                if !(self.same_gen(gen) && self.clash_put(tag, &id).await.is_ok()) {
                    return false;
                }
                let _ = self.clash_put(TAG_PROXY, tag).await;
                if eager {
                    self.clash_close_connections().await;
                }
                true
            }
        };
        for (set, is_dom) in [(foreign, false), (dom, true)] {
            if set.is_empty() {
                continue;
            }
            if eager {
                if let Some((id, ms, part)) = self.first_live(set, &groups, gen).await {
                    if apply(id.clone(), part).await { return Some((id, ms, is_dom)); }
                }
                continue;
            }
            let sem = Arc::new(tokio::sync::Semaphore::new(16));
            let mut tests = stream::iter(set)
                .map(|id| {
                    let sem = sem.clone();
                    let groups = &groups;
                    let (base, secret) = (&base, &secret);
                    async move {
                        let parts = groups.get(&id).cloned().unwrap_or_else(|| vec![id.clone()]);
                        let runs = parts.into_iter().map(|m| {
                            let sem = sem.clone();
                            async move {
                                let _permit = sem.acquire_owned().await.ok();
                                let ms = proxy_delay(&self.http, base, secret, &m, 5000).await.unwrap_or(0);
                                (m, ms)
                            }
                        });
                        let best = join_all(runs).await.into_iter().filter(|(_, ms)| *ms > 0).min_by_key(|(_, ms)| *ms);
                        match best {
                            Some((m, ms)) => (id.clone(), ms, (m != id).then_some(m)),
                            None => (id, 0, None),
                        }
                    }
                })
                .buffer_unordered(64);
            let mut best: Option<(String, i64, Option<String>)> = None;
            while let Some((id, ms, part)) = tests.next().await {
                if ms <= 0 {
                    continue;
                }
                if best.as_ref().map_or(true, |b| ms < b.1) {
                    best = Some((id, ms, part));
                }
            }
            drop(tests);
            let Some((id, ms, part)) = best else { continue };
            if !self.same_gen(gen) { return None; }
            let switch = current.map_or(true, |cur| ms + 100 < cur);
            if switch && !apply(id.clone(), part).await {
                continue;
            }
            return Some((id, ms, is_dom));
        }
        None
    }

    /// Запись в журнал и предупреждение после выбора сервера автовыбором.
    fn auto_picked(&self, p: &(String, i64, bool)) {
        let name = {
            let st = self.state.lock().unwrap();
            st.subscriptions
                .iter()
                .flat_map(|s| s.servers.iter())
                .find(|s| s.id == p.0)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| p.0.clone())
        };
        self.log(format!("[app] автовыбор: «{name}» ({} мс)", p.1));
        let mut rt = self.rt.lock().unwrap();
        if p.2 {
            rt.notice = Some(format!(
                "Зарубежные серверы не отвечают — подключено через российский «{name}». Сайты видят российский IP"
            ));
            rt.health_notice = true;
        } else if rt.health_notice {
            rt.notice = None;
            rt.health_notice = false;
        }
    }

    /// Восстанавливает связь, когда выбранный сервер не отвечает. true — получилось.
    async fn recover(&self, gen: u64, already_probed: bool) -> bool {
        if !self.same_gen(gen) { return false; }
        let old = {
            let st = self.state.lock().unwrap();
            Self::selected_name(&st).map(|n| n.0).unwrap_or_default()
        };
        let set_notice = |me: &Self, text: String| {
            let mut rt = me.rt.lock().unwrap();
            if rt.gen != gen { return; }
            rt.notice = Some(text);
            rt.health_notice = true;
        };

        if let Some(tag) = self.selected_auto_tag() {
            if !already_probed {
                if let Some(p) = self.pick_auto(&tag, true, gen).await {
                    self.auto_picked(&p);
                    self.rt.lock().unwrap().exit = None;
                    return true;
                }
            }
            set_notice(self, "Ни один сервер автовыбора сейчас не отвечает. Приложение продолжит проверять их само".into());
            return false;
        }
        if let Some(g) = self.selected_group() {
            if !already_probed && self.tune_group(&g, gen).await && self.server_delay(TAG_PROXY).await.is_some() {
                return true;
            }
        }
        if !self.settings().auto_switch {
            set_notice(self, format!("«{old}» не отвечает — выберите другой сервер"));
            return false;
        }
        let tiers = Self::monitor_plan(&self.state.lock().unwrap()).1;
        let (tags, groups) = {
            let rt = self.rt.lock().unwrap();
            (rt.tags.clone(), rt.groups.clone())
        };
        for tier in tiers {
            if !self.same_gen(gen) {
                return false;
            }
            let ids: Vec<String> = tier.into_iter().filter(|id| tags.contains(id)).collect();
            if ids.is_empty() {
                continue;
            }
            let Some((id, _, part)) = self.first_live(ids, &groups, gen).await else { continue };
            if let Some(part) = part {
                if self.clash_put(&id, &part).await.is_err() { continue; }
            }
            if !self.same_gen(gen) || self.clash_select(&id).await.is_err() { continue; }
            if !self.same_gen(gen) { return false; }
            let new = {
                let mut st = self.state.lock().unwrap();
                st.selected = Some(id.clone());
                Self::selected_name(&st).map(|n| n.0).unwrap_or_default()
            };
            self.save();
            self.refresh_profile();
            self.log(format!("[app] переключено на «{new}»"));
            set_notice(self, format!("«{old}» перестал отвечать — подключено через «{new}»"));
            self.rt.lock().unwrap().exit = None;
            return true;
        }
        set_notice(self, format!("«{old}» не отвечает, похожих рабочих серверов сейчас нет"));
        false
    }

    /// Есть ли выход в интернет обычным путём (в режиме TUN — через туннель).
    async fn internet_works(&self) -> bool {
        let client = match reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .pool_max_idle_per_host(0)
            .build()
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        const URLS: [&str; 2] = [
            "http://cp.cloudflare.com/generate_204",
            "http://www.gstatic.com/generate_204",
        ];
        for attempt in 0..2 {
            // Оба адреса проверяются одновременно, хватит одного ответа.
            let checks = URLS.iter().map(|u| {
                let c = client.clone();
                async move {
                    c.get(*u)
                        .send()
                        .await
                        .map(|r| r.status().is_success())
                        .unwrap_or(false)
                }
            });
            if join_all(checks).await.into_iter().any(|ok| ok) {
                return true;
            }
            if attempt < 1 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        false
    }

    async fn server_delay(&self, tag: &str) -> Option<i64> {
        let (base, secret) = self.clash_base();
        proxy_delay(&self.http, &base, &secret, tag, 3500).await
    }

    /// Отвечает ли выбранный сервер. Одной неудачной проверки мало: сразу после
    /// запуска ядро ещё узнаёт адрес сервера и устанавливает первое соединение,
    /// поэтому до вывода «не отвечает» проверка повторяется с паузами.
    async fn server_alive(&self, gen: u64) -> bool {
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if !self.same_gen(gen) {
                    return false;
                }
            }
            let (base, secret) = self.clash_base();
            if proxy_delay(&self.http, &base, &secret, TAG_PROXY, 5000).await.is_some() {
                return true;
            }
        }
        false
    }

    /// Android: после предупреждения «не отвечает» ещё несколько минут
    /// перепроверяет сервер и убирает предупреждение, если связь есть.
    /// (На Windows это делает постоянное наблюдение `monitor`.)
    async fn watch_notice(&self, gen: u64) {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if !self.same_gen(gen) || !self.rt.lock().unwrap().health_notice {
                return;
            }
            if self.server_delay(TAG_PROXY).await.is_some() {
                self.log("[app] сервер снова отвечает");
                self.clear_health_notice();
                return;
            }
        }
    }

    /// Узнаёт, с каким IP сайты видят пользователя через VPN, — чтобы это было
    /// видно на главном экране. Если IP российский, а выбран зарубежный сервер,
    /// предупреждает.
    async fn check_exit(&self) {
        let gen = self.rt.lock().unwrap().gen;
        // Без локального прокси проверка показала бы адрес провайдера.
        let Some(url) = self.live_proxy() else { return };
        let Ok(proxy) = reqwest::Proxy::all(&url) else { return };
        let Ok(client) = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(12))
            .user_agent("curl/8.9")
            .build()
        else { return };
        let mut found: Option<(String, String, String)> = None;
        if let Ok(r) = client.get("https://ipinfo.io/json").send().await {
            if let Ok(v) = r.json::<serde_json::Value>().await {
                if let Some(ip) = v["ip"].as_str() {
                    let cc = v["country"].as_str().unwrap_or("").to_string();
                    found = Some((ip.to_string(), cc, v["city"].as_str().unwrap_or("").to_string()));
                }
            }
        }
        if found.is_none() {
            if let Ok(r) = client.get("https://ifconfig.co/json").send().await {
                if let Ok(v) = r.json::<serde_json::Value>().await {
                    if let Some(ip) = v["ip"].as_str() {
                        let cc = v["country_iso"].as_str().unwrap_or("").to_string();
                        found = Some((ip.to_string(), cc, v["city"].as_str().unwrap_or("").to_string()));
                    }
                }
            }
        }
        let Some((ip, cc, city)) = found else { return };
        let flag: String = cc
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .filter_map(|c| char::from_u32(0x1F1E6 + (c.to_ascii_uppercase() as u32 - 'A' as u32)))
            .collect();
        let place = [format!("{flag} {cc}").trim().to_string(), city]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        let selected_domestic = {
            let st = self.state.lock().unwrap();
            Self::selected_server(&st).map(|s| s.is_domestic()).unwrap_or(false)
        } || self.rt.lock().unwrap().domestic;
        let mut rt = self.rt.lock().unwrap();
        if rt.gen != gen {
            return;
        }
        self.log(format!("[app] сайты видят IP {ip} ({place})"));
        if cc.eq_ignore_ascii_case("RU") && !selected_domestic {
            rt.notice = Some(
                "Сайты видят российский IP: сервер выходит в интернет из России. Выберите сервер в другой стране".into(),
            );
        }
        rt.exit = Some((ip, place));
    }

    /// Выбранный сервер, если у него автовыбор внутри (группа частей).
    fn selected_group(&self) -> Option<String> {
        let selected = self.state.lock().unwrap().selected.clone();
        match selected.as_deref().map(Selection::parse) {
            Some(Selection::Server(id)) if self.rt.lock().unwrap().groups.contains_key(&id) => Some(id),
            _ => None,
        }
    }

    async fn tune_group(&self, id: &str, gen: u64) -> bool {
        let groups = self.rt.lock().unwrap().groups.clone();
        let Some((_, ms, Some(part))) = self.first_live(vec![id.to_string()], &groups, gen).await else {
            return false;
        };
        if self.clash_put(id, &part).await.is_err() { return false; }
        self.log(format!("[app] внутри сервера выбран вариант {part} ({ms} мс)"));
        true
    }

    fn restore_sysproxy(&self, rt: &mut Rt) {
        match sysproxy::unset() {
            Ok(()) => rt.sysproxy_on = false,
            Err(e) => self.log(format!("[app] не удалось восстановить системный прокси: {e}")),
        }
    }

    /// Останавливает ядра, VPN и системный прокси. Kill switch не трогает.
    fn stop_process(&self) {
        let (children, was_tun) = {
            let mut rt = self.rt.lock().unwrap();
            if PLATFORM == Platform::Android {
                if rt.vpn_on || tauri_plugin_tunnelka_vpn::state().active() {
                    let _ = tauri_plugin_tunnelka_vpn::stop();
                }
                rt.vpn_on = false;
                rt.paused = false;
            }
            let was_tun = rt.child.is_some() && rt.mode == Mode::Tun;
            let children = [rt.child.take(), rt.xray.take()];
            if rt.sysproxy_on {
                self.restore_sysproxy(&mut rt);
            }
            rt.active_sub = None;
            rt.started_at = 0;
            rt.checking = false;
            rt.exit = None;
            rt.gen += 1;
            if PLATFORM != Platform::Android {
                let _ = std::fs::remove_file(&self.paths.config);
                let _ = std::fs::remove_file(&self.paths.xray_config);
            }
            (children, was_tun)
        };
        for mut c in children.into_iter().flatten() {
            crate::procs::stop_child(&mut c, Duration::from_secs(3));
        }
        if PLATFORM == Platform::Windows && was_tun {
            crate::netbind::wait_tun_gone(Duration::from_secs(2));
        }
    }

    /// Отключение VPN. Если включён kill switch, блокировка остаётся: интернет
    /// вернёт новое подключение или «Разблокировать интернет» (`unblock`).
    pub fn disconnect(&self) -> Status {
        let was = self.is_running();
        self.stop_process();
        let saved = killswitch::has_snapshot(&self.paths.data);
        if saved && !self.settings().kill_switch {
            // Kill switch в настройках уже выключен — блокировка не нужна.
            return self.unblock();
        }
        if was {
            self.log(if saved {
                "[app] отключено, политика kill switch сохранена"
            } else {
                "[app] отключено"
            });
        }
        {
            let mut rt = self.rt.lock().unwrap();
            rt.last_error = None;
            rt.notice = None;
        }
        self.status()
    }

    /// «Разблокировать интернет»: VPN останавливается, блокировка kill switch снимается.
    pub fn unblock(&self) -> Status {
        self.stop_process();
        if killswitch::has_snapshot(&self.paths.data) {
            match killswitch::disable(&self.paths.data) {
                Ok(()) => self.log("[app] kill switch снят, интернет разблокирован"),
                Err(e) => self.log(format!("[app] kill switch: {e}")),
            }
        }
        {
            let mut rt = self.rt.lock().unwrap();
            rt.last_error = None;
            rt.notice = None;
        }
        self.status()
    }

    #[cfg_attr(mobile, allow(dead_code))]
    pub async fn toggle(self: &Arc<Self>) -> Result<Status, String> {
        if self.is_running() {
            Ok(self.disconnect())
        } else {
            self.connect().await
        }
    }

    pub async fn restart_if_running(self: &Arc<Self>) -> Result<(), String> {
        if self.is_running() {
            self.connect().await.map(|_| ())
        } else {
            self.invalidate_profile()
        }
    }

    /// Выбор сервера. Если сервер есть в работающем конфиге — переключаем на лету.
    pub async fn select(self: &Arc<Self>, sel: &str) -> Result<Status, String> {
        let (is_auto, tag, domestic) = {
            let mut st = self.state.lock().unwrap();
            let picked = find_selection(&st.subscriptions, sel).ok_or("сервер не найден")?;
            let r = match picked {
                Picked::All => (true, TAG_AUTO.to_string(), false),
                Picked::Auto(sub) => (true, auto_tag(&sub.id), false),
                Picked::Server(_, s) => (false, s.id.clone(), s.is_domestic()),
            };
            st.selected = Some(sel.to_string());
            r
        };
        self.save();
        let (running, in_config, domestic_now) = {
            let mut rt = self.rt.lock().unwrap();
            self.reap(&mut rt);
            (Self::live(&rt) && !rt.paused, rt.tags.contains(&tag), rt.domestic)
        };
        if !running {
            self.invalidate_profile()?;
            if self.rt.lock().unwrap().paused {
                return Ok(self.disconnect());
            }
            return Ok(self.status());
        }
        // Автовыбор проверяет серверы, только если запущен с ним; российский
        // сервер меняет маршруты («белый интернет») — в этих случаях перезапуск.
        if is_auto || !in_config || domestic != domestic_now {
            self.connect().await?;
            return Ok(self.status());
        }
        if let Err(e) = self.clash_select(&tag).await {
            self.log(format!("[app] переключение на лету не удалось ({e}), перезапуск"));
            self.connect().await?;
            return Ok(self.status());
        }
        {
            let mut rt = self.rt.lock().unwrap();
            rt.exit = None;
            rt.notice = None;
        }
        self.refresh_profile();
        let gen = {
            let mut rt = self.rt.lock().unwrap();
            rt.gen += 1;
            rt.checking = true;
            rt.gen
        };
        let me = self.clone();
        tauri::async_runtime::spawn(async move { me.health_watch(gen).await });
        Ok(self.status())
    }

    /// Адреса сервера для списка выбора IP: основной адрес (с разрешённым
    /// доменом), узлы балансировщика Xray, найденные провайдерские и добавленные
    /// пользователем адреса.
    pub async fn server_ips(&self, id: &str) -> Vec<ServerIp> {
        let found = {
            let st = self.state.lock().unwrap();
            st.subscriptions
                .iter()
                .flat_map(|s| s.servers.iter())
                .find(|x| x.id == id)
                .map(|x| {
                    (
                        x.address.clone(),
                        x.port,
                        x.extra_addresses.clone(),
                        x.auto_addresses.clone(),
                        x.xray.clone(),
                    )
                })
        };
        let Some((address, port, extra, auto, xray)) = found else { return vec![]; };
        let xray_eps = xray
            .as_ref()
            .map(tunnelka_core::xray::balancer_endpoints)
            .unwrap_or_default();

        // Собираем кандидатов в стабильном порядке без дублей.
        let mut candidates: Vec<(String, u16, Option<String>)> = vec![];
        let mut push_cand = |raw: &str, ep_port: u16, custom: Option<String>| {
            let e = raw.trim();
            if e.is_empty() {
                return;
            }
            let p = if ep_port == 0 { port } else { ep_port };
            if candidates.iter().any(|(a, cp, _)| a.eq_ignore_ascii_case(e) && *cp == p) {
                return;
            }
            candidates.push((e.to_string(), p, custom));
        };
        push_cand(&address, port, None);
        for e in &extra {
            push_cand(e, port, Some(e.clone()));
        }
        for (ep_addr, ep_port) in &xray_eps {
            push_cand(ep_addr, *ep_port, None);
        }
        for e in &auto {
            push_cand(e, port, None);
        }

        // Разрешаем все доменные кандидаты параллельно (с опорой на dns.hosts Xray
        // и запасным DoH, если системный DNS не ответил).
        let xray_ref = xray.as_ref();
        let resolved: Vec<Vec<String>> = join_all(candidates.iter().map(|(e, ep_port, _)| async move {
            if e.parse::<std::net::IpAddr>().is_ok() {
                return vec![e.clone()];
            }
            resolve_server_host(e, *ep_port, xray_ref).await
        }))
        .await;

        let mut out: Vec<ServerIp> = vec![];
        for ((e, ep_port, custom), ips) in candidates.into_iter().zip(resolved) {
            let opt_port = (ep_port != port).then_some(ep_port);
            if e.parse::<std::net::IpAddr>().is_ok() {
                if !out.iter().any(|o| o.ip == e && o.port == opt_port) {
                    out.push(ServerIp { host: String::new(), ip: e, custom, port: opt_port });
                }
                continue;
            }
            if ips.is_empty() {
                if !out.iter().any(|o| o.host.eq_ignore_ascii_case(&e) && o.ip.is_empty() && o.port == opt_port) {
                    out.push(ServerIp { host: e, ip: String::new(), custom, port: opt_port });
                }
            } else {
                for ip in ips {
                    if !out.iter().any(|o| o.ip == ip && o.port == opt_port) {
                        out.push(ServerIp { host: e.clone(), ip, custom: custom.clone(), port: opt_port });
                    }
                }
            }
        }
        out
    }

    /// Добавить свой адрес (IP или хост) к серверу — например, из панели
    /// провайдера. Пустая строка — удалить все добавленные адреса; префикс `-`
    /// (`-1.2.3.4`) — удалить конкретный добавленный адрес.
    pub async fn add_server_address(
        self: &Arc<Self>,
        id: &str,
        address: String,
    ) -> Result<Status, String> {
        let raw = address.trim();
        let (removing, cleaned) = if let Some(rest) = raw.strip_prefix('-') {
            (true, normalize_host_or_ip(rest).unwrap_or_else(|| rest.trim().to_string()))
        } else if raw.is_empty() {
            (true, String::new())
        } else {
            let Some(c) = normalize_host_or_ip(raw) else {
                return Err("некорректный адрес — ожидается IP или домен (без порта)".into());
            };
            (false, c)
        };
        let mut need_restart = false;
        {
            let mut st = self.state.lock().unwrap();
            let sub = st
                .subscriptions
                .iter_mut()
                .find(|s| s.servers.iter().any(|x| x.id == id))
                .ok_or("сервер не найден")?;
            let srv = sub.servers.iter_mut().find(|x| x.id == id).unwrap();
            if removing {
                if cleaned.is_empty() {
                    if srv
                        .pinned_ip
                        .as_ref()
                        .map(|p| srv.extra_addresses.iter().any(|e| e.eq_ignore_ascii_case(p)))
                        .unwrap_or(false)
                    {
                        srv.pinned_ip = None;
                        need_restart = true;
                    }
                    srv.extra_addresses.clear();
                } else {
                    srv.extra_addresses.retain(|e| !e.eq_ignore_ascii_case(&cleaned));
                    if srv.pinned_ip.as_ref().map(|p| p.eq_ignore_ascii_case(&cleaned)).unwrap_or(false) {
                        srv.pinned_ip = None;
                        need_restart = true;
                    }
                }
            } else if !srv.extra_addresses.iter().any(|e| e.eq_ignore_ascii_case(&cleaned)) {
                srv.extra_addresses.push(cleaned);
            }
        }
        self.save();
        if need_restart {
            let _ = self.restart_if_running().await;
        }
        Ok(self.status())
    }

    /// TCP-пинг конкретного адреса (0 — нет ответа). Для списка IP сервера.
    /// На Windows в режиме TUN подключается в обход виртуального адаптера.
    pub async fn ping_ip(&self, host: String, port: u16) -> i64 {
        let bypass_tun = PLATFORM == Platform::Windows && {
            let rt = self.rt.lock().unwrap();
            Self::live(&rt) && !rt.paused && rt.mode == Mode::Tun
        };
        if bypass_tun {
            tcp_rtt(&host, port, true).await.unwrap_or(0)
        } else {
            tcp_ping(&host, port).await.unwrap_or(0)
        }
    }

    /// Закрепить или снять закрепление IP у сервера. Если VPN запущен —
    /// перезапуск с новым конфигом, чтобы адрес применился сразу.
    pub async fn pin_server_ip(self: &Arc<Self>, id: &str, ip: Option<String>) -> Result<Status, String> {
        let ip = match ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(raw) => Some(
                normalize_host_or_ip(&raw)
                    .ok_or("некорректный адрес — ожидается IP или домен (без порта)")?,
            ),
            None => None,
        };
        {
            let mut st = self.state.lock().unwrap();
            let sub = st
                .subscriptions
                .iter_mut()
                .find(|s| s.servers.iter().any(|x| x.id == id))
                .ok_or("сервер не найден")?;
            sub.servers
                .iter_mut()
                .find(|x| x.id == id)
                .unwrap()
                .pinned_ip = ip;
        }
        self.save();
        let _ = self.restart_if_running().await;
        Ok(self.status())
    }

    pub async fn save_settings(self: &Arc<Self>, mut new: Settings) -> Result<Status, String> {
        self.writable()?;
        let old = self.settings();
        if new.mixed_port != 0 && new.mixed_port < 1024 {
            return Err(format!("порт {} недопустим, используйте 1024–65535 или 0", new.mixed_port));
        }
        // Раздача — только с телефона через точку доступа.
        if PLATFORM != Platform::Android {
            new.allow_lan = false;
        }
        if new.allow_lan && new.lan_port < 1024 {
            return Err(format!("порт {} недопустим, используйте 1024–65535", new.lan_port));
        }
        if new.allow_lan && !old.allow_lan {
            tauri_plugin_tunnelka_vpn::approve_sharing()?;
        }
        if new.lan_password.trim().len() < 6 {
            new.lan_password = old.lan_password.clone();
        }
        new.split.normalize();
        if PLATFORM == Platform::Windows && new.mode != Mode::Tun && !new.split.app_routes.is_empty() {
            return Err("для индивидуальных правил приложений включите режим TUN".into());
        }
        if new.autostart != old.autostart {
            autostart::set(new.autostart, &self.paths.data)?;
        }
        let connection_changed = {
            let mut a = old.clone();
            let mut b = new.clone();
            // Эти настройки не требуют переподключения.
            for s in [&mut a, &mut b] {
                s.autostart = false;
                s.auto_connect = false;
                s.notification = true;
                s.user_agent.clear();
                s.auto_switch = true;
                s.switch_order.clear();
            }
            a != b
        };
        let notify_changed = old.notification != new.notification
            || old.auto_switch != new.auto_switch
            || old.switch_order != new.switch_order;
        self.state.lock().unwrap().settings = new;
        self.save();
        let ks_off = old.kill_switch && !self.settings().kill_switch;
        if connection_changed {
            self.restart_if_running().await?;
        } else if notify_changed {
            self.refresh_profile();
        }
        // Kill switch выключили, когда VPN не работает: блокировка больше не нужна.
        if ks_off && !self.is_running() && killswitch::has_snapshot(&self.paths.data) {
            return Ok(self.unblock());
        }
        Ok(self.status())
    }

    // -----------------------------------------------------------------------
    // Clash API ядра: переключение, задержки, трафик
    // -----------------------------------------------------------------------

    fn clash_base(&self) -> (String, String) {
        let rt = self.rt.lock().unwrap();
        (
            format!("http://127.0.0.1:{}", rt.run.clash_port),
            rt.run.secret.clone(),
        )
    }

    async fn clash_select(&self, tag: &str) -> Result<(), String> {
        self.clash_put(TAG_PROXY, tag).await?;
        self.log(format!("[app] сервер переключён: {tag}"));
        Ok(())
    }

    /// Выбор внутри группы-селектора sing-box.
    async fn clash_put(&self, group: &str, tag: &str) -> Result<(), String> {
        let (base, secret) = self.clash_base();
        clash_put_at(&self.http, &base, &secret, group, tag).await
    }

    /// Закрывает зависшие соединения в sing-box после переключения с неработающего сервера.
    async fn clash_close_connections(&self) {
        let (base, secret) = self.clash_base();
        let _ = self
            .http
            .delete(format!("{base}/connections"))
            .bearer_auth(secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await;
    }

    /// Активный конечный сервер (host, port, protocol) по Clash API:
    /// проходит цепочку селекторов `proxy` → `auto`/`auto-*` → сервер (и часть группы).
    async fn active_endpoint(&self, base: &str, secret: &str) -> Option<(String, u16, String)> {
        let mut visited = vec![];
        if let Ok(resp) = self
            .http
            .get(format!("{base}/proxies"))
            .bearer_auth(secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(proxies) = v.get("proxies").and_then(|p| p.as_object()) {
                    let mut cur = TAG_PROXY.to_string();
                    for _ in 0..6 {
                        let Some(next) = proxies
                            .get(&cur)
                            .and_then(|p| p.get("now"))
                            .and_then(|n| n.as_str())
                            .filter(|s| !s.is_empty())
                        else {
                            break;
                        };
                        if visited.iter().any(|x| x == next) {
                            break;
                        }
                        visited.push(next.to_string());
                        cur = next.to_string();
                    }
                }
            }
        }
        let st = self.state.lock().unwrap();
        let mut matched: Option<(Server, Option<String>)> = None;
        for (i, tag) in visited.iter().enumerate() {
            if let Some(s) = st
                .subscriptions
                .iter()
                .flat_map(|sub| sub.servers.iter())
                .find(|s| s.id == *tag)
            {
                let part = visited.get(i + 1).cloned();
                matched = Some((s.clone(), part));
            }
        }
        let (srv, part) = matched.or_else(|| Self::selected_server(&st).map(|s| (s, None)))?;
        Some(endpoint_of(&srv, part.as_deref()))
    }

    /// Задержка через работающее подключение, мс (для главного экрана).
    /// Сначала проверяет, что туннель отвечает, затем измеряет TCP-пинг до
    /// активного сервера — так же, как кнопка «Проверить пинг».
    pub async fn current_delay(&self) -> Option<i64> {
        let bypass_tun = {
            let mut rt = self.rt.lock().unwrap();
            self.reap(&mut rt);
            if !Self::live(&rt) || rt.paused || rt.busy {
                return None;
            }
            PLATFORM == Platform::Windows && rt.mode == Mode::Tun
        };
        let ms = self.server_delay(TAG_PROXY).await?;
        let (base, secret) = self.clash_base();
        if let Some((host, port, proto)) = self.active_endpoint(&base, &secret).await {
            return Some(display_delay(&host, port, &proto, ms, bypass_tun).await);
        }
        Some(ms)
    }

    pub async fn traffic(&self) -> Option<Traffic> {
        {
            let mut rt = self.rt.lock().unwrap();
            self.reap(&mut rt);
            if !Self::live(&rt) || rt.paused {
                return None;
            }
        }
        let (base, secret) = self.clash_base();
        let v: serde_json::Value = self
            .http
            .get(format!("{base}/connections"))
            .bearer_auth(secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        Some(Traffic {
            up: v["uploadTotal"].as_u64().unwrap_or(0),
            down: v["downloadTotal"].as_u64().unwrap_or(0),
            connections: v["connections"].as_array().map(|a| a.len()).unwrap_or(0),
        })
    }

    /// Задержка до серверов подписки (`*` — всех подписок), мс. Серверы из
    /// работающего подключения проверяются через него, остальные — через
    /// временно запущенное ядро. Результаты появляются по мере готовности
    /// (`ping_progress`). 0 — нет ответа.
    pub async fn ping(&self, sub_id: &str) -> HashMap<String, i64> {
        let servers: Vec<Server> = {
            let st = self.state.lock().unwrap();
            let mut seen = std::collections::HashSet::new();
            st.subscriptions
                .iter()
                .filter(|s| sub_id == "*" || s.id == sub_id)
                .flat_map(|s| s.servers.iter())
                .filter(|x| x.usable() && seen.insert(x.id.clone()))
                .cloned()
                .collect()
        };
        let (live, tags, groups) = {
            let mut rt = self.rt.lock().unwrap();
            self.reap(&mut rt);
            rt.ping_partial.clear();
            (Self::live(&rt) && !rt.paused, rt.tags.clone(), rt.groups.clone())
        };
        let (via_live, rest): (Vec<Server>, Vec<Server>) =
            servers.into_iter().partition(|s| live && tags.contains(&s.id));
        let mut out = HashMap::new();
        let live_task = async {
            if via_live.is_empty() {
                return HashMap::new();
            }
            let (base, secret) = self.clash_base();
            self.ping_servers(&base, &secret, &via_live, &groups).await
        };
        let temp_task = async {
            if rest.is_empty() {
                return HashMap::new();
            }
            match self.temp_core(&rest, false).await {
                Ok(tc) => self.ping_servers(&tc.base, &tc.secret, &rest, &tc.groups).await,
                Err(e) => {
                    self.log(format!("[app] проверка через ядро не удалась ({e}), TCP-пинг"));
                    let tasks = rest.clone().into_iter().map(|s| async move {
                        let ms = if s.is_udp() {
                        -1
                    } else {
                        let host = s.pinned_ip.as_deref().unwrap_or(&s.address);
                        tcp_ping(host, s.port).await.unwrap_or(0)
                    };
                        (s.id.clone(), ms)
                    });
                    join_all(tasks).await.into_iter().collect()
                }
            }
        };
        let (a, b) = futures::join!(live_task, temp_task);
        out.extend(a);
        out.extend(b);
        out
    }

    /// Проверка новой версии приложения на GitHub (только по кнопке).
    pub async fn check_update(&self) -> Result<UpdateInfo, String> {
        let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
        let text = self.get_text_any(&url).await?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("ответ GitHub не разобран: {e}"))?;
        let tag = v["tag_name"].as_str().unwrap_or_default();
        let latest = tag.trim_start_matches('v').to_string();
        let current = env!("CARGO_PKG_VERSION").to_string();
        let want = |name: &str| match PLATFORM {
            Platform::Android => name.ends_with(".apk"),
            _ => name.ends_with("-setup.exe") || name.ends_with(".exe"),
        };
        let asset = v["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| want(a["name"].as_str().unwrap_or_default()));
        let notes: String = v["body"].as_str().unwrap_or_default().chars().take(1500).collect();
        let asset_url = asset
            .and_then(|a| a["browser_download_url"].as_str())
            .unwrap_or_default()
            .to_string();
        let available = newer(&latest, &current) && !asset_url.is_empty();
        self.rt.lock().unwrap().update_url = available.then(|| asset_url.clone());
        Ok(UpdateInfo {
            available,
            current,
            latest,
            notes,
            url: asset_url,
            size: asset.and_then(|a| a["size"].as_u64()).unwrap_or(0),
            page: v["html_url"].as_str().unwrap_or_default().to_string(),
        })
    }

    /// Текст по адресу: напрямую, а если не вышло — через работающий VPN.
    async fn get_text_any(&self, url: &str) -> Result<String, String> {
        let direct = self
            .http
            .get(url)
            .header("User-Agent", "Tunnelka")
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let resp = match direct {
            Ok(r) => r,
            Err(e) => {
                let Some(proxy) = self.live_proxy() else { return Err(format!("нет связи с GitHub: {e}")) };
                let c = reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(&proxy).map_err(|e| e.to_string())?)
                    .timeout(Duration::from_secs(20))
                    .build()
                    .map_err(|e| e.to_string())?;
                c.get(url)
                    .header("User-Agent", "Tunnelka")
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .map_err(|e| format!("нет связи с GitHub: {e}"))?
            }
        };
        resp.text().await.map_err(|e| e.to_string())
    }

    /// Скачивает установщик новой версии в `dir`. Возвращает путь к файлу.
    pub async fn download_update(&self, url: &str, dir: &std::path::Path) -> Result<PathBuf, String> {
        let parsed = reqwest::Url::parse(url).map_err(|_| "недопустимый адрес обновления")?;
        let prefix = format!("/{REPO}/releases/download/");
        let expected_ok = match self.rt.lock().unwrap().update_url.as_deref() {
            Some(expected) => expected == url,
            None => true,
        };
        let allowed = expected_ok
            && parsed.scheme() == "https"
            && parsed.host_str() == Some("github.com")
            && parsed.path().starts_with(&prefix)
            && !parsed.path().contains("..");
        if !allowed {
            return Err("недопустимый адрес обновления".into());
        }
        let raw_name = parsed.path().rsplit('/').next().unwrap_or("");
        let clean: String = raw_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect();
        let clean = clean.trim_start_matches('.');
        let fallback = if PLATFORM == Platform::Android { "tunnelka-update.apk" } else { "tunnelka-update.exe" };
        let name = if clean.is_empty() { fallback } else { clean };
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let path = dir.join(name);
        let build = |proxy: Option<String>| -> Result<reqwest::Client, String> {
            let mut b = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(15))
                .read_timeout(Duration::from_secs(30));
            b = match proxy {
                Some(p) => b.proxy(reqwest::Proxy::all(&p).map_err(|e| e.to_string())?),
                None => b.no_proxy(),
            };
            b.build().map_err(|e| e.to_string())
        };
        let mut last = String::new();
        for proxy in [None, self.live_proxy()] {
            if last.len() > 0 && proxy.is_none() {
                break;
            }
            let client = build(proxy)?;
            match self.download_with(&client, url, &path).await {
                Ok(()) => return Ok(path),
                Err(e) => last = e,
            }
        }
        Err(format!("не удалось скачать обновление: {last}"))
    }

    async fn download_with(&self, client: &reqwest::Client, url: &str, path: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        let mut resp = client
            .get(url)
            .header("User-Agent", "Tunnelka")
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.to_string())?;
        let total = resp.content_length().unwrap_or(0);
        self.rt.lock().unwrap().update_progress = (0, total);
        let tmp = path.with_extension("part");
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        let mut got = 0u64;
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            f.write_all(&chunk).map_err(|e| e.to_string())?;
            got += chunk.len() as u64;
            self.rt.lock().unwrap().update_progress = (got, total);
        }
        drop(f);
        if total > 0 && got != total {
            return Err("файл скачался не полностью".into());
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn update_progress(&self) -> (u64, u64) {
        self.rt.lock().unwrap().update_progress
    }

    /// Промежуточные результаты идущей проверки пинга.
    pub fn ping_progress(&self) -> HashMap<String, i64> {
        self.rt.lock().unwrap().ping_partial.clone()
    }

    /// Проверка серверов через Clash API ядра. Сначала настоящий запрос через
    /// сервер (у сервера с вариантами — через каждый вариант); у рабочих затем
    /// показывается пинг до самого сервера — время одного TCP-соединения, как в
    /// других клиентах. Если его измерить нельзя (UDP-протоколы, чужой TUN),
    /// остаётся время запроса. Одновременно идёт не больше 16 проверок:
    /// сотни соединений разом провайдер может принять за атаку.
    async fn ping_servers(
        &self,
        base: &str,
        secret: &str,
        servers: &[Server],
        groups: &HashMap<String, Vec<String>>,
    ) -> HashMap<String, i64> {
        use futures::stream::{self, StreamExt};
        let bypass_tun = PLATFORM == Platform::Windows && {
            let rt = self.rt.lock().unwrap();
            Self::live(&rt) && !rt.paused && rt.mode == Mode::Tun
        };
        let sem = Arc::new(tokio::sync::Semaphore::new(16));
        stream::iter(servers.to_vec())
            .map(|s| {
                let sem = sem.clone();
                async move {
                    let members = groups.get(&s.id).cloned().unwrap_or_else(|| vec![s.id.clone()]);
                    let tests = members.into_iter().map(|m| {
                        let sem = sem.clone();
                        async move {
                            let _permit = sem.acquire_owned().await.ok();
                            let ms = proxy_delay(&self.http, base, secret, &m, 4000).await.unwrap_or(0);
                            (m, ms)
                        }
                    });
                    let best = join_all(tests).await.into_iter().filter(|(_, ms)| *ms > 0).min_by_key(|(_, ms)| *ms);
                    let shown = match best {
                        None => 0,
                        Some((part, ms)) => {
                            let (host, port, proto) = endpoint_of(&s, Some(&part));
                            display_delay(&host, port, &proto, ms, bypass_tun).await
                        }
                    };
                    self.rt.lock().unwrap().ping_partial.insert(s.id.clone(), shown);
                    (s.id.clone(), shown)
                }
            })
            .buffer_unordered(64)
            .collect()
            .await
    }

    /// Временное ядро с указанными серверами (без TUN и системного прокси).
    /// `with_proxy` — открыть локальный прокси с паролем (для загрузки подписки).
    /// Процессы останавливаются, когда результат выходит из области видимости.
    async fn temp_core(&self, servers: &[Server], with_proxy: bool) -> Result<TempCore, String> {
        if !self.paths.singbox.exists() {
            return Err("нет ядра sing-box".into());
        }
        let (built, run) = {
            let st = self.state.lock().unwrap();
            let mut settings = st.settings.clone();
            settings.allow_lan = false;
            settings.log_level = "error".into();
            settings.split.app_mode = AppMode::Off;
            settings.split.app_routes.clear();
            settings.split.site_routes.clear();
            let refs: Vec<&Server> = servers.iter().collect();
            let n_xray = if self.paths.xray.exists() { singbox::xray_count(&refs, &settings) } else { 0 };
            let mut ports = free_ports(2 + n_xray)?;
            let clash_port = ports.remove(0);
            let mixed = ports.remove(0);
            let run = Runtime {
                mixed_port: if with_proxy { mixed } else { 0 },
                mixed_auth: with_proxy,
                clash_port,
                secret: random_token(),
                socks_user: random_token()[..10].to_string(),
                socks_pass: random_token(),
                xray_ports: ports,
            };
            let default = if servers.len() > 1 { TAG_AUTO.to_string() } else { servers[0].id.clone() };
            let built = singbox::build(&BuildInput {
                settings: &settings,
                servers: refs,
                autos: vec![],
                default,
                ruleset_dir: Some(&self.paths.ruleset_dir),
                xray_process: self.paths.xray.exists().then_some(XRAY_EXE),
                mode: Mode::Proxy,
                platform: PLATFORM,
                runtime: &run,
            })?;
            (built, run)
        };
        let dir = self.paths.data.join("probe").join(&random_token()[..8]);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut guard = Probe { children: vec![], dir: dir.clone() };
        let xray_port = built.xray.as_ref().and_then(|_| run.xray_ports.first().copied());
        if let Some(x) = &built.xray {
            let p = dir.join("xray.json");
            write_private(&p, x)?;
            guard.children.push(self.spawn(&self.paths.xray, &["run".as_ref(), "-c".as_ref(), p.as_os_str()], "[проверка xray] ")?);
        }
        let p = dir.join("config.json");
        write_private(&p, &built.singbox)?;
        guard.children.push(self.spawn(
            &self.paths.singbox,
            &["run".as_ref(), "-c".as_ref(), p.as_os_str(), "-D".as_ref(), dir.as_os_str(), "--disable-color".as_ref()],
            "[проверка] ",
        )?);
        let base = format!("http://127.0.0.1:{}", run.clash_port);
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            if guard.children.iter_mut().any(|c| matches!(c.try_wait(), Ok(Some(_)))) {
                return Err("ядро завершилось".into());
            }
            let sb_ok = self
                .http
                .get(format!("{base}/version"))
                .bearer_auth(&run.secret)
                .timeout(Duration::from_millis(500))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false);
            let xr_ok = match xray_port {
                Some(port) if sb_ok => tokio::time::timeout(
                    Duration::from_millis(300),
                    tokio::net::TcpStream::connect(("127.0.0.1", port)),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false),
                _ => sb_ok,
            };
            if xr_ok {
                break;
            }
            if std::time::Instant::now() > deadline {
                return Err("ядро не ответило".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let proxy = with_proxy.then(|| {
            format!("http://{}:{}@127.0.0.1:{}", run.socks_user, run.socks_pass, run.mixed_port)
        });
        Ok(TempCore { _guard: guard, base, secret: run.secret, proxy, groups: built.groups })
    }

    /// Выход из приложения: ядра останавливаются. Блокировка kill switch
    /// остаётся (если он включён в настройках): интернет вернёт подключение или
    /// кнопка «Разблокировать интернет» после следующего запуска.
    #[cfg_attr(mobile, allow(dead_code))]
    pub fn shutdown(&self) {
        self.stop_process();
        if killswitch::has_snapshot(&self.paths.data) && !self.settings().kill_switch {
            let _ = killswitch::disable(&self.paths.data);
        }
    }
}

/// Разрешает домен VPN-сервера в список IP: сначала статические `dns.hosts` из
/// конфига Xray, затем системный резолвер (в Windows TUN домены серверов идут
/// через `dns-direct`), и как запасной путь — DoH, если системный DNS не ответил.
async fn resolve_server_host(host: &str, port: u16, xray: Option<&serde_json::Value>) -> Vec<String> {
    let mut out: Vec<String> = xray
        .map(|xv| tunnelka_core::xray::dns_host_ips(xv, host))
        .unwrap_or_default();
    let host_owned = host.to_string();
    let sys_ips = tokio::time::timeout(Duration::from_secs(5), async move {
        let mut v: Vec<String> = vec![];
        if let Ok(addrs) = tokio::net::lookup_host((host_owned.as_str(), port)).await {
            for a in addrs {
                let s = a.ip().to_string();
                if !v.contains(&s) {
                    v.push(s);
                }
            }
        }
        v
    })
    .await
    .unwrap_or_default();
    for ip in sys_ips {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        for ip in subscription::doh_resolve(host).await {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Репозиторий с выпусками приложения.
const REPO: &str = "ImVl1/Tunnelka_VPN";

/// Новая версия приложения.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub current: String,
    pub latest: String,
    pub notes: String,
    pub url: String,
    pub size: u64,
    pub page: String,
}

/// `a` новее `b` (версии вида 1.3.5, релиз новее пре-релиза той же версии).
fn newer(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> ([u64; 3], bool, String) {
        let v = v.trim().trim_start_matches('v');
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, p),
            None => (v, ""),
        };
        let mut nums = [0u64; 3];
        for (dst, part) in nums.iter_mut().zip(core.split('.')) {
            *dst = part.parse().unwrap_or(0);
        }
        (nums, pre.is_empty(), pre.to_string())
    };
    parse(a) > parse(b)
}

/// Выбор по умолчанию внутри подписки: автовыбор, если рабочих серверов больше одного,
/// иначе единственный рабочий сервер.
fn default_for_sub(sub: &Subscription) -> Option<String> {
    let mut usable = sub.servers.iter().filter(|s| s.usable());
    let first = usable.next()?;
    if usable.next().is_some() {
        Some(format!("{}{}", Selection::AUTO_PREFIX, sub.id))
    } else {
        Some(first.id.clone())
    }
}

/// Приводит `st.selected` в соответствие с оставшимися подписками и серверами.
fn repair_selection(st: &mut Persisted) {
    let usable_subs = st
        .subscriptions
        .iter()
        .filter(|s| s.servers.iter().any(|x| x.usable()))
        .count();
    let valid = match st.selected.as_deref().map(Selection::parse) {
        Some(Selection::AutoAll) => usable_subs > 1,
        Some(Selection::Auto(sub_id)) => st
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .map(|s| s.servers.iter().filter(|x| x.usable()).count() > 1)
            .unwrap_or(false),
        Some(Selection::Server(id)) => st
            .subscriptions
            .iter()
            .any(|s| s.servers.iter().any(|x| x.id == id && x.usable())),
        None => false,
    };
    if valid {
        return;
    }
    if let Some(Selection::Auto(sub_id)) = st.selected.as_deref().map(Selection::parse) {
        if let Some(sub) = st.subscriptions.iter().find(|s| s.id == sub_id) {
            if let Some(pick) = default_for_sub(sub) {
                st.selected = Some(pick);
                return;
            }
        }
    }
    st.selected = st.subscriptions.iter().find_map(default_for_sub);
}

async fn clash_put_at(
    http: &reqwest::Client,
    base: &str,
    secret: &str,
    group: &str,
    tag: &str,
) -> Result<(), String> {
    let r = http
        .put(format!("{base}/proxies/{}", enc(group)))
        .bearer_auth(secret)
        .json(&serde_json::json!({ "name": tag }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if r.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", r.status()))
    }
}

/// Что выбрано: автовыбор по всем подпискам, автовыбор подписки или сервер.
pub enum Picked<'a> {
    All,
    Auto(&'a Subscription),
    Server(&'a Subscription, &'a Server),
}

/// Находит выбранное по строке выбора.
pub fn find_selection<'a>(subs: &'a [Subscription], sel: &str) -> Option<Picked<'a>> {
    match Selection::parse(sel) {
        Selection::AutoAll => subs.iter().any(|s| s.servers.iter().any(|x| x.usable())).then_some(Picked::All),
        Selection::Auto(sub_id) => subs.iter().find(|s| s.id == sub_id).map(Picked::Auto),
        Selection::Server(id) => subs.iter().find_map(|sub| {
            sub.servers
                .iter()
                .find(|s| s.id == id)
                .map(|srv| Picked::Server(sub, srv))
        }),
    }
}

/// Адрес, порт и протокол сервера; для сервера с автовыбором — выбранной части.
fn endpoint_of(s: &Server, best: Option<&str>) -> (String, u16, String) {
    if let Some(ip) = &s.pinned_ip {
        return (ip.clone(), s.port, s.protocol.clone());
    }
    let part = best
        .and_then(|t| t.rsplit_once('~'))
        .and_then(|(_, i)| i.parse::<usize>().ok())
        .and_then(|i| s.xray.as_ref().map(|x| tunnelka_core::xray::expand(x)).and_then(|p| p.into_iter().nth(i)));
    match part {
        Some(p) => {
            let m = tunnelka_core::xray::primary(&p);
            let (a, port) = tunnelka_core::xray::outbound_endpoint(m);
            (a, port, m["protocol"].as_str().unwrap_or("").to_string())
        }
        None => (s.address.clone(), s.port, s.protocol.clone()),
    }
}

/// Запасной адрес проверки: если gstatic.com не ответил через сервер (медленный
/// первый TLS-запрос, сбой у Google), это ещё не значит, что сервер не работает.
const URL_TEST_ALT: &str = "http://cp.cloudflare.com/generate_204";

/// Задержка через outbound по Clash API, мс: сначала основной адрес, при
/// неудаче — запасной. Так один сбойный адрес не делает сервер «нерабочим».
async fn proxy_delay(http: &reqwest::Client, base: &str, secret: &str, tag: &str, timeout_ms: u32) -> Option<i64> {
    match proxy_delay_url(http, base, secret, tag, timeout_ms, URL_TEST).await {
        Some(ms) => Some(ms),
        None => proxy_delay_url(http, base, secret, tag, timeout_ms, URL_TEST_ALT).await,
    }
}

/// Задержка через outbound (сервер или группу) по Clash API до адреса `test`, мс.
async fn proxy_delay_url(
    http: &reqwest::Client,
    base: &str,
    secret: &str,
    tag: &str,
    timeout_ms: u32,
    test: &str,
) -> Option<i64> {
    let url = format!("{base}/proxies/{}/delay?timeout={timeout_ms}&url={}", enc(tag), enc(test));
    let v: serde_json::Value = http
        .get(url)
        .bearer_auth(secret)
        .timeout(Duration::from_millis(timeout_ms as u64 + 2000))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    v["delay"].as_i64().filter(|d| *d > 0)
}

/// Временное ядро: адрес Clash API, ключ, локальный прокси и группы серверов.
struct TempCore {
    _guard: Probe,
    base: String,
    secret: String,
    proxy: Option<String>,
    groups: HashMap<String, Vec<String>>,
}

/// Процессы временной проверки серверов: останавливаются в любом случае.
struct Probe {
    children: Vec<Child>,
    dir: PathBuf,
}

impl Drop for Probe {
    fn drop(&mut self) {
        for c in self.children.iter_mut() {
            crate::procs::stop_child(c, Duration::from_millis(800));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Системный прокси Windows принимает подключения без пароля только на loopback.
fn mixed_listener(platform: Platform, mode: Mode, configured: u16, random: u16) -> (u16, bool) {
    let system_proxy = platform == Platform::Windows && mode == Mode::Proxy;
    let port = if system_proxy && configured != 0 { configured } else { random };
    (port, !system_proxy)
}

/// Записывает конфиг, доступный только текущему пользователю (на Unix/Android).
fn write_private(path: &PathBuf, value: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Тег для адреса Clash API.
fn enc(tag: &str) -> String {
    tag.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Показываемая задержка сервера: для TCP-протоколов — время одного TCP-рукопожатия
/// до сервера (как в других клиентах), для UDP или если измерение не удалось —
/// задержка тестового запроса через туннель.
async fn display_delay(host: &str, port: u16, proto: &str, http_ms: i64, bypass_tun: bool) -> i64 {
    if host.is_empty() || matches!(proto, "hysteria" | "hysteria2" | "tuic") {
        http_ms
    } else {
        // Меньше 3 мс до зарубежного сервера не бывает — значит,
        // соединение перехватил чужой VPN; показываем проверку.
        tcp_rtt(host, port, bypass_tun)
            .await
            .filter(|r| *r >= 3)
            .unwrap_or(http_ms)
    }
}

/// Время TCP-соединения с сервером, мс (на Windows в режиме TUN — мимо туннеля).
async fn tcp_rtt(host: &str, port: u16, bypass_tun: bool) -> Option<i64> {
    let addr = tokio::net::lookup_host((host, port)).await.ok().and_then(|it| {
        let all: Vec<std::net::SocketAddr> = it.collect();
        all.iter().find(|a| a.is_ipv4()).or(all.first()).copied()
    })?;
    tauri::async_runtime::spawn_blocking(move || crate::netbind::connect_ms(addr, bypass_tun, Duration::from_secs(2)))
        .await
        .ok()
        .flatten()
}

/// Очищает и проверяет IP или домен (отрезает `scheme://`, `[...]` у IPv6 и случайный `:port`).
fn normalize_host_or_ip(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.split(['/', '?', '#']).next().unwrap_or("");
    }
    if let Some(v6) = s.strip_prefix('[') {
        let (inside, tail) = v6.split_once(']')?;
        if !tail.is_empty() && tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).is_none() {
            return None;
        }
        return inside.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string());
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    // Если вставили `host:443` или `1.2.3.4:443` (одно двоеточие + порт) — берём хост.
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') && p.parse::<u16>().is_ok() {
            s = h;
            if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                return Some(ip.to_string());
            }
        } else {
            return None;
        }
    }
    let s = s.trim_matches('.');
    let valid = !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && s.chars().any(|c| c.is_ascii_alphabetic());
    valid.then(|| s.to_ascii_lowercase())
}

async fn tcp_ping(host: &str, port: u16) -> Option<i64> {
    let start = std::time::Instant::now();
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    match tokio::time::timeout(Duration::from_secs(4), tokio::net::TcpStream::connect(addr)).await
    {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as i64),
        _ => None,
    }
}

fn push_log(logs: &Mutex<VecDeque<String>>, line: String) {
    let mut l = logs.lock().unwrap();
    l.push_back(line);
    // Ядра пишут сотни строк в минуту. Чтобы они не вытесняли редкие и важные
    // сообщения приложения (ошибки, диагностику), первыми удаляются строки ядер.
    while l.len() > MAX_LOG_LINES {
        let own = |x: &String| x.starts_with("[app]") || x.starts_with("[ks]") || x.starts_with("[vpn]");
        match l.iter().position(|x| !own(x)) {
            Some(i) => {
                l.remove(i);
            }
            None => {
                l.pop_front();
            }
        }
    }
}

fn pipe_logs<R: std::io::Read + Send + 'static>(
    r: R,
    logs: Arc<Mutex<VecDeque<String>>>,
    prefix: &'static str,
) {
    std::thread::spawn(move || {
        let reader = BufReader::new(r);
        for line in reader.lines().map_while(Result::ok) {
            push_log(&logs, format!("{prefix}{line}"));
        }
    });
}

#[cfg(test)]
mod health_tests {
    use std::io::Write;
    use super::*;

    fn synthetic_engine(dir: &std::path::Path, load_error: Option<String>) -> Arc<Engine> {
        let mut paths = Paths::new(dir.to_owned(), None, None);
        // Исключаем запуск установленных ядер, в том числе при проверке перезапуска.
        paths.singbox = dir.join("absent-test-core");
        paths.xray = dir.join("absent-test-xray");
        Arc::new(Engine {
            paths,
            rt: Mutex::new(Rt::default()),
            state: Mutex::new(Persisted::default()),
            load_error,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        })
    }

    #[test]
    fn removing_live_auto_member_rebuilds_or_stops_instead_of_using_stale_config() {
        let dir = std::env::current_dir().unwrap().join(random_token());
        std::fs::create_dir(&dir).unwrap();
        let engine = synthetic_engine(&dir, None);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        engine.add_manual("trojan://p@a.invalid:443\ntrojan://p@b.invalid:443").unwrap();
        let sub = engine.snapshot().subscriptions.remove(0);
        let first = &sub.servers[0].id;
        let second = &sub.servers[1].id;
        assert_eq!(engine.snapshot().selected.as_deref(), Some("auto:manual"));
        // Подменяем только признак активности. Недоступное ядро обязано остановить старую сессию.
        engine.rt.lock().unwrap().vpn_on = true;
        let err = runtime.block_on(engine.remove_server(first)).unwrap_err();
        assert!(err.contains("absent-test-core"));
        let saved = read_state(&engine.paths.state).unwrap();
        assert_eq!(saved.selected.as_ref(), Some(second));
        assert_eq!(saved.subscriptions[0].servers.len(), 1);
        assert!(engine.rt.lock().unwrap().gen > 0);

        let mut other = sub.clone();
        other.id = "second".into();
        other.servers.truncate(1);
        {
            let mut state = engine.state.lock().unwrap();
            state.subscriptions.push(other);
            state.selected = Some(Selection::AUTO_ALL.into());
        }
        engine.rt.lock().unwrap().vpn_on = true;
        let err = runtime.block_on(engine.remove_subscription("second")).unwrap_err();
        assert!(err.contains("absent-test-core"));
        let saved = read_state(&engine.paths.state).unwrap();
        assert_eq!(saved.subscriptions.len(), 1);
        assert_eq!(saved.selected.as_ref(), Some(second));
        std::fs::remove_file(&engine.paths.state).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn mixed_listener_tracks_effective_mode_including_fallback() {
        assert_eq!(mixed_listener(Platform::Windows, Mode::Tun, 8080, 45678), (45678, true));
        assert_eq!(mixed_listener(Platform::Windows, Mode::Proxy, 8080, 45678), (8080, false));
        assert_eq!(mixed_listener(Platform::Windows, Mode::Proxy, 0, 45679), (45679, false));
        assert_eq!(mixed_listener(Platform::Android, Mode::Tun, 8080, 45678), (45678, true));
    }

    #[test]
    fn missing_state_is_new_but_corrupt_or_newer_state_is_not() {
        let dir = std::env::current_dir().unwrap().join(random_token());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("state.json");
        assert!(read_state(&path).unwrap().subscriptions.is_empty());
        for raw in ["{", r#"{"format":999}"#] {
            std::fs::write(&path, raw).unwrap();
            let error = read_state(&path).unwrap_err();
            let engine = synthetic_engine(&dir, Some(error));
            assert!(engine.add_manual("trojan://p@a.invalid:443").is_err());
            engine.save();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn android_profile_invalidation_keeps_state_and_is_idempotent() {
        let dir = std::env::current_dir().unwrap().join(random_token());
        std::fs::create_dir(&dir).unwrap();
        let paths = Paths::new(dir.clone(), None, Some(dir.clone()));
        for file in [&paths.state, &paths.config, &paths.xray_config, &paths.vpn_dir.join("profile.json")] {
            std::fs::write(file, "{}").unwrap();
        }
        remove_profile_files(&paths).unwrap();
        remove_profile_files(&paths).unwrap();
        assert!(paths.state.exists());
        assert!(!paths.vpn_dir.join("profile.json").exists());
        assert!(!paths.config.exists() && !paths.xray_config.exists());
        std::fs::remove_file(paths.state).unwrap();
        std::fs::remove_dir(paths.vpn_dir).unwrap();
        std::fs::remove_dir(paths.ruleset_dir).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn fast_group_member_wins_while_another_probe_is_stalled() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut rt = Rt::default();
        rt.vpn_on = true;
        rt.run.clash_port = listener.local_addr().unwrap().port();
        let engine = Engine {
            paths: Paths::new(std::env::temp_dir(), None, None),
            rt: Mutex::new(rt),
            state: Mutex::new(Persisted::default()),
            load_error: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let peer = std::thread::spawn(move || {
            let mut stalled = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                if line.contains("/slow/") {
                    stalled.push(stream);
                } else {
                    assert!(line.contains("/fast/"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"delay\":25}").unwrap();
                }
            }
            // Keep the unanswered connection open past the test deadline.
            std::thread::sleep(Duration::from_millis(1500));
        });
        let groups = HashMap::from([("group".into(), vec!["slow".into(), "fast".into()])]);
        let gen = engine.rt.lock().unwrap().gen;
        tauri::async_runtime::block_on(async {
            let winner = tokio::time::timeout(Duration::from_secs(1),
                engine.first_live(vec!["group".into()], &groups, gen)).await.unwrap();
            assert_eq!(winner, Some(("group".into(), 25, Some("fast".into()))));
        });
        peer.join().unwrap();
    }

    #[test]
    fn version_comparison_handles_short_and_prerelease_tags() {
        assert!(!newer("1.4.0", "1.4"));
        assert!(!newer("1.4.2", "1.4.2"));
        assert!(newer("1.4.3", "1.4.2"));
        assert!(newer("1.5", "1.4.9"));
        assert!(newer("1.5.0", "1.5.0-beta.1"));
        assert!(!newer("1.5.0-beta.1", "1.5.0"));
    }

    #[test]
    fn selection_repairs_when_auto_all_loses_second_subscription() {
        let mk_sub = |id: &str, links: &[&str]| Subscription {
            id: id.into(),
            name: id.into(),
            url: Some(format!("https://{id}.example.com")),
            info: None,
            updated_at: 0,
            update_interval_h: 12,
            support_url: None,
            web_page_url: None,
            announce: None,
            last_error: None,
            servers: links
                .iter()
                .filter_map(|l| tunnelka_core::links::link_to_server(l, id))
                .collect(),
        };
        let l1 = "vless://u@a.example.com:443?security=tls#A";
        let l2 = "vless://u@b.example.com:443?security=tls#B";
        let mut st = Persisted {
            subscriptions: vec![mk_sub("s1", &[l1]), mk_sub("s2", &[l2])],
            selected: Some(Selection::AUTO_ALL.into()),
            ..Default::default()
        };
        repair_selection(&mut st);
        assert_eq!(st.selected.as_deref(), Some("auto+"));

        // Осталась одна подписка с одним сервером — «auto+» и «auto:s1» скрыты, выбирается сам сервер.
        st.subscriptions.pop();
        repair_selection(&mut st);
        assert_eq!(st.selected, Some(st.subscriptions[0].servers[0].id.clone()));
    }

    #[test]
    fn active_endpoint_resolves_selector_chain_and_pinned_ip() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::current_dir().unwrap().join(random_token());
        std::fs::create_dir(&dir).unwrap();
        let engine = synthetic_engine(&dir, None);
        engine.add_manual("vless://u@de.example.com:8443?security=tls#DE").unwrap();
        let srv_id = {
            let mut st = engine.state.lock().unwrap();
            let srv = &mut st.subscriptions[0].servers[0];
            srv.pinned_ip = Some("198.51.100.42".into());
            srv.id.clone()
        };
        let body = serde_json::json!({
            "proxies": {
                "proxy": { "now": "auto" },
                "auto": { "now": srv_id }
            }
        })
        .to_string();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert!(line.contains("GET /proxies "));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let base = format!("http://127.0.0.1:{port}");
        let ep = tauri::async_runtime::block_on(engine.active_endpoint(&base, "sec"));
        assert_eq!(ep, Some(("198.51.100.42".into(), 8443, "vless".into())));
        peer.join().unwrap();
        let _ = std::fs::remove_file(&engine.paths.state);
        let _ = std::fs::remove_dir(dir);
    }

    #[test]
    fn normalize_host_or_ip_strips_ports_and_rejects_garbage() {
        assert_eq!(normalize_host_or_ip("185.220.101.44"), Some("185.220.101.44".into()));
        assert_eq!(normalize_host_or_ip("185.220.101.44:8443"), Some("185.220.101.44".into()));
        assert_eq!(normalize_host_or_ip("NL-01.Example.com:443"), Some("nl-01.example.com".into()));
        assert_eq!(normalize_host_or_ip("[2001:db8::1]:443"), Some("2001:db8::1".into()));
        assert_eq!(normalize_host_or_ip("2001:db8::1"), Some("2001:db8::1".into()));
        assert_eq!(normalize_host_or_ip("https://edge.example.com/path"), Some("edge.example.com".into()));
        assert_eq!(normalize_host_or_ip("bad:host:name"), None);
        assert_eq!(normalize_host_or_ip("999.1.1.1"), None);
        assert_eq!(normalize_host_or_ip("-bad.com"), None);
    }

    #[test]
    fn server_ips_includes_xray_balancer_and_dns_hosts() {
        let dir = std::env::current_dir().unwrap().join(random_token());
        std::fs::create_dir(&dir).unwrap();
        let engine = synthetic_engine(&dir, None);
        let body = serde_json::json!([{
            "remarks": "🇳🇱 Multi",
            "dns": {"hosts": {"edge.invalid": ["198.51.100.10", "198.51.100.11"]}},
            "outbounds": [
                {"tag": "node-1", "protocol": "vless", "settings": {"address": "edge.invalid", "port": 443, "id": "u1"}},
                {"tag": "node-2", "protocol": "vless", "settings": {"address": "203.0.113.20", "port": 8443, "id": "u2"}},
                {"tag": "node-3", "protocol": "vless", "settings": {"address": "203.0.113.30", "port": 443, "id": "u3"}}
            ],
            "routing": {
                "balancers": [{"tag": "auto", "selector": ["node-"]}],
                "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}]
            }
        }])
        .to_string();
        engine.add_manual(&body).unwrap();
        let srv_id = {
            let mut st = engine.state.lock().unwrap();
            // Имитируем старый state.json, где auto_addresses ещё не был заполнен:
            // server_ips должен всё равно извлечь узлы из x.xray.
            st.subscriptions[0].servers[0].auto_addresses.clear();
            st.subscriptions[0].servers[0].id.clone()
        };
        let ips = tauri::async_runtime::block_on(engine.server_ips(&srv_id));
        assert_eq!(
            ips,
            vec![
                ServerIp { host: "edge.invalid".into(), ip: "198.51.100.10".into(), custom: None, port: None },
                ServerIp { host: "edge.invalid".into(), ip: "198.51.100.11".into(), custom: None, port: None },
                ServerIp { host: String::new(), ip: "203.0.113.20".into(), custom: None, port: Some(8443) },
                ServerIp { host: String::new(), ip: "203.0.113.30".into(), custom: None, port: None },
            ]
        );
        let _ = std::fs::remove_file(&engine.paths.state);
        let _ = std::fs::remove_dir(dir);
    }
}
