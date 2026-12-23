//! Загрузка и разбор подписок: base64/текстовые списки ссылок и JSON sing-box,
//! заголовки profile-title, subscription-userinfo, profile-update-interval и т.п.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde_json::Value;

use crate::links::{b64_decode_str, link_to_server, server_id};
use crate::model::{Server, SubInfo};

/// Результат загрузки подписки.
#[derive(Debug, Clone, Default)]
pub struct Fetched {
    pub title: Option<String>,
    pub info: Option<SubInfo>,
    pub update_interval_h: Option<u32>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub announce: Option<String>,
    pub servers: Vec<Server>,
}

impl Fetched {
    /// Не подменяем рабочую подписку списком одних диагностических записей.
    pub fn require_usable(&self) -> Result<(), String> {
        if self.servers.iter().any(Server::usable) {
            Ok(())
        } else {
            Err("не найдено ни одного поддерживаемого сервера".into())
        }
    }
}

/// Значения заголовков вида `base64:...` декодируются.
fn header_text(v: &str) -> String {
    let v = v.trim();
    match v.strip_prefix("base64:") {
        Some(b) => b64_decode_str(b).unwrap_or_else(|| v.to_string()),
        None => v.to_string(),
    }
}

pub fn parse_userinfo(v: &str) -> SubInfo {
    let mut info = SubInfo::default();
    for part in v.split(';') {
        if let Some((k, val)) = part.split_once('=') {
            let n = val.trim().parse::<f64>().unwrap_or(0.0).max(0.0) as u64;
            match k.trim() {
                "upload" => info.upload = n,
                "download" => info.download = n,
                "total" => info.total = n,
                "expire" => info.expire = n,
                _ => {}
            }
        }
    }
    info
}

/// Применяет заголовок ответа (или строку `#key: value` из тела).
fn apply_header(f: &mut Fetched, key: &str, value: &str) {
    match key.to_ascii_lowercase().as_str() {
        "profile-title" => f.title = Some(header_text(value)).filter(|s| !s.is_empty()),
        "subscription-userinfo" => f.info = Some(parse_userinfo(value)),
        "profile-update-interval" => {
            f.update_interval_h = value.trim().parse::<u32>().ok().filter(|h| *h > 0)
        }
        "support-url" => f.support_url = Some(value.trim().to_string()),
        "profile-web-page-url" => f.web_page_url = Some(value.trim().to_string()),
        "announce" => f.announce = Some(header_text(value)).filter(|s| !s.is_empty()),
        "content-disposition" => {
            if f.title.is_none() {
                if let Some(name) = value.split("filename=").nth(1) {
                    let name = name.trim_matches(|c| c == '"' || c == '\'' || c == ' ');
                    if !name.is_empty() {
                        f.title = Some(name.to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Разбирает тело подписки. `seed` делает id серверов уникальными в пределах подписки.
pub fn parse_body(body: &str, seed: &str) -> Fetched {
    let mut f = Fetched::default();
    parse_body_into(&mut f, body, seed);
    f
}

fn parse_body_into(f: &mut Fetched, body: &str, seed: &str) {
    let body = body.trim_start_matches('\u{feff}').trim();

    // JSON: конфиг sing-box (UA sing-box/Hiddify) или конфиги Xray (UA Happ/v2RayTun).
    if body.starts_with('{') || body.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Value>(body) {
            f.servers = servers_from_xray_json(&v, seed);
            if f.servers.is_empty() {
                f.servers = servers_from_singbox_json(&v, seed);
            }
            return;
        }
    }

    let text = if body.contains("://") {
        body.to_string()
    } else {
        b64_decode_str(body).unwrap_or_default()
    };

    let mut seen = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(meta) = line.strip_prefix('#') {
            if let Some((k, v)) = meta.split_once(':') {
                apply_header(f, k.trim(), v);
            }
            continue;
        }
        if !seen.insert(line.to_string()) {
            continue;
        }
        if let Some(s) = link_to_server(line, seed) {
            f.servers.push(s);
        }
    }
}

const SUPPORTED: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "socks",
    "http",
];

fn servers_from_xray_json(v: &Value, seed: &str) -> Vec<Server> {
    let configs: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![v],
        _ => vec![],
    };
    let mut out = vec![];
    let mut seen = HashSet::new();
    for cfg in configs {
        // У Xray outbound'ы описаны полем "protocol", у sing-box — "type".
        let Some((name, ob)) = crate::xray::outbound_from_config(cfg) else {
            continue;
        };
        let key = ob.to_string();
        if !seen.insert(key.clone()) {
            continue;
        }
        let main = crate::xray::primary(&ob);
        let (address, port) = crate::xray::outbound_endpoint(main);
        let transport = crate::xray::outbound_label(main);
        let mut auto_addresses = vec![];
        for (ep_addr, _) in crate::xray::balancer_endpoints(&ob) {
            if !ep_addr.eq_ignore_ascii_case(&address)
                && !auto_addresses.iter().any(|x: &String| x.eq_ignore_ascii_case(&ep_addr))
            {
                auto_addresses.push(ep_addr);
            }
        }
        out.push(Server {
            id: server_id(&format!("{seed}|xray|{key}")),
            name,
            link: String::new(),
            protocol: main["protocol"].as_str().unwrap_or("xray").to_string(),
            address,
            port,
            transport,
            outbound: None,
            xray: Some(ob),
            error: None,
            pinned_ip: None,
            extra_addresses: vec![],
            auto_addresses,
        });
    }
    out
}

fn servers_from_singbox_json(v: &Value, seed: &str) -> Vec<Server> {
    let mut out = vec![];
    let Some(list) = v.get("outbounds").and_then(|o| o.as_array()) else {
        return out;
    };
    for ob in list {
        let Some(kind) = ob.get("type").and_then(|t| t.as_str()) else {
            continue;
        };
        if !SUPPORTED.contains(&kind) || ob.get("server").is_none() {
            continue;
        }
        let mut outbound = ob.clone();
        let name = outbound
            .as_object_mut()
            .and_then(|o| o.remove("tag"))
            .and_then(|t| t.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| kind.to_string());
        if let Some(o) = outbound.as_object_mut() {
            // Эти поля зависят от чужого конфига (детуры, резолверы) — убираем.
            for k in ["detour", "domain_resolver", "domain_strategy", "bind_interface"] {
                o.remove(k);
            }
        }
        let address = ob["server"].as_str().unwrap_or("").to_string();
        let net = match ob.get("transport").and_then(|t| t.get("type")).and_then(|t| t.as_str()) {
            Some(t) => t,
            None if matches!(kind, "hysteria2" | "tuic") => "udp",
            None => "tcp",
        };
        let sec = match ob.get("tls") {
            Some(t)
                if t.get("reality")
                    .and_then(|r| r.get("enabled"))
                    .and_then(|e| e.as_bool())
                    == Some(true)
                    || (t.get("reality").is_some() && t["reality"].get("enabled").is_none()) =>
            {
                "reality"
            }
            Some(t)
                if t.get("enabled").and_then(|e| e.as_bool()) != Some(false)
                    && !matches!(kind, "hysteria2" | "tuic") =>
            {
                "tls"
            }
            _ => "",
        };
        let transport = crate::links::transport_label(net, sec);
        let port = ob["server_port"].as_u64().unwrap_or(0) as u16;
        out.push(Server {
            id: server_id(&format!("{seed}|json|{}", outbound)),
            name,
            link: String::new(),
            protocol: kind.to_string(),
            address,
            port,
            transport,
            outbound: Some(outbound),
            xray: None,
            error: None,
            pinned_ip: None,
            extra_addresses: vec![],
            auto_addresses: vec![],
        });
    }
    out
}

/// Скачивает подписку. `via_proxy` — путь через локальный прокси ядра
/// (`http://логин:пароль@127.0.0.1:порт`), если прямой доступ к панели закрыт.
///
/// Без прокси сначала пробуем обычный DNS, а если не вышло — узнаём адрес
/// через DNS-over-HTTPS: провайдеры часто подменяют DNS-ответы для сайтов VPN.
pub async fn fetch(
    url: &str,
    user_agent: &str,
    seed: &str,
    via_proxy: Option<&str>,
) -> Result<Fetched, String> {
    let resp = match send(url, user_agent, via_proxy, None).await {
        Ok(r) => r,
        Err(first) if via_proxy.is_none() => {
            let mut got = None;
            if let Some((host, port)) = host_port(url) {
                for ip in doh_resolve(&host).await.into_iter().take(3) {
                    if let Ok(r) = send(url, user_agent, None, Some((&host, std::net::SocketAddr::new(ip, port)))).await {
                        got = Some(r);
                        break;
                    }
                }
            }
            got.ok_or_else(|| format!("не удалось загрузить подписку: {first}"))?
        }
        Err(e) => return Err(format!("не удалось загрузить подписку: {e}")),
    };
    if !resp.status().is_success() {
        return Err(format!("сервер подписки ответил {}", resp.status()));
    }
    let mut f = Fetched::default();
    for (k, v) in resp.headers() {
        if let Ok(v) = v.to_str() {
            apply_header(&mut f, k.as_str(), v);
        }
    }
    // Ограничиваем размер ответа: подписка не бывает больше нескольких мегабайт.
    const MAX: usize = 8 * 1024 * 1024;
    if resp.content_length().unwrap_or(0) as usize > MAX {
        return Err("ответ сервера подписки слишком большой".into());
    }
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX {
            return Err("ответ сервера подписки слишком большой".into());
        }
    }
    let body = String::from_utf8_lossy(&buf).into_owned();
    parse_body_into(&mut f, &body, seed);
    f.require_usable()?;
    Ok(f)
}

/// Скачивает ответ как текст (без разбора подписки). Для вспомогательных
/// запросов вроде «полный конфиг провайдера». Поддерживает прокси и DoH-обход.
pub async fn fetch_text(url: &str, user_agent: &str, via_proxy: Option<&str>) -> Result<String, String> {
    const MAX: usize = 8 * 1024 * 1024;
    let resp = match send(url, user_agent, via_proxy, None).await {
        Ok(r) => r,
        Err(first) if via_proxy.is_none() => {
            let mut got = None;
            if let Some((host, port)) = host_port(url) {
                for ip in doh_resolve(&host).await.into_iter().take(3) {
                    if let Ok(r) = send(url, user_agent, None, Some((&host, std::net::SocketAddr::new(ip, port)))).await {
                        got = Some(r);
                        break;
                    }
                }
            }
            got.ok_or(first)?
        }
        Err(e) => return Err(e),
    };
    if !resp.status().is_success() {
        return Err(format!("сервер ответил {}", resp.status()));
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut resp = resp;
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX {
            return Err("ответ слишком большой".into());
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Эндпоинты (адреса серверов) одного конфига Xray: плоский `settings.address`
/// и `vnext`/`servers` всех выходных прокси-outbound'ов. Промежуточные реле
/// цепочек (`dialerProxy` / `proxySettings`) исключаются, чтобы общий ретранслятор
/// не склеивал разные страны в конфиг-«помойку». DNS-адреса `tcp://…` пропускаются.
fn config_endpoints(c: &Value) -> Vec<String> {
    let mut out = vec![];
    let Some(list) = c.get("outbounds").and_then(|o| o.as_array()) else { return out };
    let mut relays = HashSet::new();
    for ob in list {
        if let Some(t) = ob.pointer("/streamSettings/sockopt/dialerProxy").and_then(|t| t.as_str()) {
            relays.insert(t.to_string());
        }
        if let Some(t) = ob.pointer("/proxySettings/tag").and_then(|t| t.as_str()) {
            relays.insert(t.to_string());
        }
    }
    let is_proxy = |ob: &&Value| {
        let proto = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
        matches!(proto, "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria")
    };
    let non_relay: Vec<&Value> = list
        .iter()
        .filter(is_proxy)
        .filter(|ob| {
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            tag.is_empty() || !relays.contains(tag)
        })
        .collect();
    let targets: Vec<&Value> = if non_relay.is_empty() {
        list.iter().filter(is_proxy).collect()
    } else {
        non_relay
    };
    let mut push = |a: &str| {
        let a = a.trim();
        if !a.is_empty() && !a.contains("://") && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(a)) {
            out.push(a.to_string());
        }
    };
    for ob in targets {
        if let Some(a) = ob.pointer("/settings/address").and_then(|a| a.as_str()) {
            push(a);
        }
        for key in ["vnext", "servers"] {
            let Some(arr) = ob.get("settings").and_then(|s| s.get(key)).and_then(|a| a.as_array()) else { continue };
            for e in arr {
                if let Some(a) = e.get("address").and_then(|a| a.as_str()) {
                    push(a);
                }
            }
        }
    }
    out
}

/// Карта «адрес сервера → другие эндпоинты этого же сервера» из списка конфигов Xray.
///
/// Провайдеры отдают по User-Agent клиента массив конфигов — по одному на группу
/// серверов, и в каждом лежат все адреса одной логической машины (балансировка).
/// Общий конфиг-«помойка», где собраны адреса почти всех групп, отбрасывается:
/// он считается общим, если делит хотя бы один адрес с 5+ другими конфигами.
pub fn alternatives_from_configs(v: &Value) -> HashMap<String, Vec<String>> {
    let configs: Vec<&Value> = match v {
        Value::Array(a) if a.len() >= 2 => a.iter().collect(),
        _ => return HashMap::new(), // один конфиг — не с чем сопоставлять
    };
    let eps: Vec<Vec<String>> = configs.iter().map(|c| config_endpoints(c)).filter(|e| !e.is_empty()).collect();
    if eps.len() < 2 {
        return HashMap::new();
    }
    // Отбрасываем общие конфиги-«помойки»: те, что делят адрес хотя бы с
    // пятью другими конфигами.
    let shared_with = |i: usize| {
        (0..eps.len())
            .filter(|&j| j != i)
            .filter(|&j| eps[j].iter().any(|h| eps[i].iter().any(|x| x == h)))
            .count()
    };
    let keep: Vec<usize> = (0..eps.len()).filter(|&i| shared_with(i) < 5).collect();
    if keep.is_empty() {
        return HashMap::new();
    }
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for &i in &keep {
        for h in &eps[i] {
            let entry = map.entry(h.clone()).or_default();
            for other in &eps[i] {
                if other != h && !entry.iter().any(|x| x == other) {
                    entry.push(other.clone());
                }
            }
        }
    }
    map
}

async fn send(
    url: &str,
    user_agent: &str,
    via_proxy: Option<&str>,
    pin: Option<(&str, std::net::SocketAddr)>,
) -> Result<reqwest::Response, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10));
    builder = match via_proxy {
        Some(p) => builder.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?),
        None => builder.no_proxy(),
    };
    if let Some((host, addr)) = pin {
        builder = builder.resolve(host, addr);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    client
        .get(url)
        .header("Accept", "*/*")
        .send()
        .await
        .map_err(|e| error_chain(&e))
}

/// Полная причина ошибки: reqwest сам пишет только «error sending request».
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut cur = e.source();
    while let Some(s) = cur {
        let t = s.to_string();
        if !parts.iter().any(|p| p.contains(&t)) {
            parts.push(t);
        }
        cur = s.source();
    }
    // Адрес подписки (с ключом) в тексте ошибки не нужен.
    parts
        .into_iter()
        .map(|p| match p.find(" for url (") {
            Some(i) => p[..i].to_string(),
            None => p,
        })
        .collect::<Vec<_>>()
        .join(": ")
}

fn host_port(url: &str) -> Option<(String, u16)> {
    let u = reqwest::Url::parse(url).ok()?;
    let host = u.host_str()?.to_string();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some((host, u.port_or_known_default()?))
}

/// IPv4-адреса домена через DNS-over-HTTPS (Cloudflare, Google) — по IP, без
/// обычного DNS.
pub async fn doh_resolve(host: &str) -> Vec<std::net::IpAddr> {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return vec![];
    };
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={host}&type=A"),
        format!("https://8.8.8.8/resolve?name={host}&type=A"),
        format!("https://1.0.0.1/dns-query?name={host}&type=A"),
    ];
    for url in endpoints {
        let Ok(r) = client.get(&url).header("Accept", "application/dns-json").send().await else {
            continue;
        };
        let Ok(text) = r.text().await else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
        let ips: Vec<std::net::IpAddr> = v["Answer"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["type"].as_u64() == Some(1))
            .filter_map(|a| a["data"].as_str()?.parse().ok())
            .collect();
        if !ips.is_empty() {
            return ips;
        }
    }
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn base64_list_with_meta() {
        let raw = "#profile-title: base64:0JzQvtC5INCS0J/QnQ==\nvless://u@a.com:443?security=tls#A\nvless://u@a.com:443?security=tls#A\ntrojan://p@b.com:443#B\n";
        let body = base64::engine::general_purpose::STANDARD.encode(raw);
        let f = parse_body(&body, "x");
        assert_eq!(f.servers.len(), 2, "дубликаты должны отбрасываться");
        assert_eq!(f.title.as_deref(), Some("Мой ВПН"));
    }

    #[test]
    fn require_at_least_one_supported_server() {
        let unsupported = "unknown://test.invalid:1234";
        assert!(parse_body("", "test").require_usable().is_err());
        assert!(parse_body(unsupported, "test").require_usable().is_err());
        let mixed = parse_body(&format!("{unsupported}\ntrojan://p@test.invalid:443"), "test");
        assert_eq!(mixed.servers.len(), 2);
        assert!(mixed.require_usable().is_ok());
    }

    #[test]
    fn userinfo() {
        let i = parse_userinfo("upload=100; download=200; total=1073741824; expire=1767225600");
        assert_eq!(i.download, 200);
        assert_eq!(i.total, 1073741824);
        assert_eq!(i.expire, 1767225600);
    }

    #[test]
    fn singbox_json() {
        let body = r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["a"]},{"type":"vless","tag":"🇩🇪 DE","server":"de.example.com","server_port":443,"uuid":"u","tls":{"enabled":true,"reality":{"enabled":true}},"detour":"x"},{"type":"hysteria2","tag":"🇫🇮 FI","server":"fi.example.com","server_port":443,"password":"p","tls":{"enabled":true}},{"type":"direct","tag":"direct"}]}"#;
        let f = parse_body(body, "x");
        assert_eq!(f.servers.len(), 2);
        assert_eq!(f.servers[0].name, "🇩🇪 DE");
        assert_eq!(f.servers[0].transport, "tcp · reality");
        assert_eq!(f.servers[1].transport, "udp");
        let ob = f.servers[0].outbound.as_ref().unwrap();
        assert!(ob.get("tag").is_none() && ob.get("detour").is_none());
    }

    #[test]
    fn xray_json_array() {
        let body = r#"[{"remarks":"NL xhttp","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"nl.example.com","port":443,"id":"u","encryption":"none"},"streamSettings":{"network":"xhttp","security":"reality"}},{"tag":"direct","protocol":"freedom"}]},
                       {"remarks":"DE tcp","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example.com","port":8443,"users":[{"id":"u"}]}]},"streamSettings":{"network":"tcp","security":"reality"}}]}]"#;
        let f = parse_body(body, "x");
        assert_eq!(f.servers.len(), 2);
        assert!(f.servers[0].needs_xray());
        assert_eq!(f.servers[0].transport, "xhttp · reality");
        assert_eq!(f.servers[1].port, 8443);
    }

    #[test]
    fn alternatives_map_from_configs() {
        let cfg = |hosts: &[&str]| serde_json::json!({
            "outbounds": hosts.iter().enumerate().map(|(i, h)| serde_json::json!({
                "tag": format!("proxy-{i}"),
                "protocol": "vless",
                "settings": {"vnext": [{"address": h, "port": 443}]}
            })).collect::<Vec<_>>()
        });
        // Общий конфиг-«помойка» делит адреса с пятью группами — должен отброситься.
        let global = cfg(&["h1","h2","h3","h4","h5","h6","h7","h8","h9","h10","h11","h12","h13","h14","h15"]);
        let arr = serde_json::json!([
            global,
            cfg(&["h1", "nl-main", "nl-alt1", "nl-alt2"]),
            cfg(&["h2", "de-main", "de-alt"]),
            cfg(&["h3", "fi-main"]),
            cfg(&["h4", "lv-main"]),
            cfg(&["h5", "pl-main"]),
            cfg(&["h6", "us-main"]),
        ]);
        let map = alternatives_from_configs(&arr);
        let nl = map.get("nl-main").cloned().unwrap_or_default();
        assert!(nl.iter().any(|x| x == "nl-alt1") && nl.iter().any(|x| x == "nl-alt2"));
        assert!(!nl.iter().any(|x| x == "de-main"), "чужие эндпоинты не должны попадать");
        let de = map.get("de-main").cloned().unwrap_or_default();
        assert!(de.iter().any(|x| x == "de-alt"));
        // Один конфиг — сопоставлять не с чем.
        assert!(alternatives_from_configs(&serde_json::json!([cfg(&["a"])] )).is_empty());
    }

    #[test]
    fn xray_json_balancer_populates_auto_addresses() {
        let body = r#"[{
            "remarks": "🇳🇱 Multi",
            "outbounds": [
                {"tag": "proxy-1", "protocol": "vless", "settings": {"address": "198.51.100.1", "port": 443, "id": "u"}},
                {"tag": "proxy-2", "protocol": "vless", "settings": {"address": "198.51.100.2", "port": 443, "id": "u"}},
                {"tag": "proxy-3", "protocol": "vless", "settings": {"address": "nl3.example.com", "port": 8443, "id": "u"}}
            ],
            "routing": {
                "balancers": [{"tag": "auto", "selector": ["proxy-"]}],
                "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}]
            }
        }]"#;
        let f = parse_body(body, "x");
        assert_eq!(f.servers.len(), 1);
        assert_eq!(f.servers[0].address, "198.51.100.1");
        assert_eq!(f.servers[0].auto_addresses, vec!["198.51.100.2", "nl3.example.com"]);
    }

    #[test]
    fn alternatives_ignore_shared_relay_and_read_flat_address() {
        let chained = |hosts: &[&str]| {
            let mut obs = vec![serde_json::json!({
                "tag": "shared-relay",
                "protocol": "vless",
                "settings": {"address": "ru-relay.example.com", "port": 443, "id": "r"}
            })];
            for (i, h) in hosts.iter().enumerate() {
                obs.push(serde_json::json!({
                    "tag": format!("exit-{i}"),
                    "protocol": "vless",
                    "settings": {"address": h, "port": 443, "id": "u"},
                    "streamSettings": {"sockopt": {"dialerProxy": "shared-relay"}}
                }));
            }
            serde_json::json!({"outbounds": obs})
        };
        // Шесть стран через одно общее реле — реле не должно превращать все конфиги в «помойку».
        let arr = serde_json::json!([
            chained(&["nl-1.example.com", "nl-2.example.com"]),
            chained(&["de-1.example.com", "de-2.example.com"]),
            chained(&["fi-1.example.com"]),
            chained(&["lv-1.example.com"]),
            chained(&["pl-1.example.com"]),
            chained(&["us-1.example.com"]),
        ]);
        let map = alternatives_from_configs(&arr);
        assert_eq!(map.get("nl-1.example.com").cloned().unwrap_or_default(), vec!["nl-2.example.com"]);
        assert_eq!(map.get("de-1.example.com").cloned().unwrap_or_default(), vec!["de-2.example.com"]);
        assert!(!map.contains_key("ru-relay.example.com"));
    }
}
