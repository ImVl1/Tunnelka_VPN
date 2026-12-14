//! Kill switch для Windows запрашивает блокировку исходящих соединений по
//! умолчанию. Другие разрешающие правила Windows продолжают действовать.
//!
//! Работает через политику брандмауэра «блокировать исходящие по умолчанию» и
//! разрешающие правила в группе «Tunnelka Kill Switch». Исходная политика
//! сохраняется в файл и восстанавливается при отключении.

use std::path::{Path, PathBuf};

#[cfg_attr(not(windows), allow(dead_code))]
pub const GROUP: &str = "Tunnelka Kill Switch";

/// Файл-маркер с сохранённой политикой брандмауэра.
fn state_file(data: &Path) -> PathBuf {
    data.join("killswitch.json")
}

pub fn has_snapshot(data: &Path) -> bool {
    state_file(data).exists()
}

/// Маркер нужен для восстановления. Текущее состояние проверяем отдельно.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Protection {
    Off,
    Unverified,
    Failed,
    Partial,
    Active,
}

pub fn protection(
    snapshot: bool,
    requested_while_running: bool,
    busy: bool,
    activation_failed: bool,
) -> Protection {
    if busy && (snapshot || requested_while_running) {
        return Protection::Unverified;
    }
    if activation_failed && (snapshot || requested_while_running) {
        return Protection::Failed;
    }
    if !snapshot {
        return if requested_while_running { Protection::Failed } else { Protection::Off };
    }
    #[cfg(windows)]
    if let Ok((current, covered)) = firewall_profiles() {
        return coverage(current, covered);
    }
    Protection::Unverified
}

#[cfg(any(windows, test))]
fn coverage(current: i32, covered: i32) -> Protection {
    // Биты Domain, Private, Public. Неизвестный профиль не считаем защищённым.
    if current == 0 || current & !7 != 0 {
        Protection::Unverified
    } else if current & covered == 0 {
        Protection::Failed
    } else if covered != 7 {
        Protection::Partial
    } else {
        Protection::Active
    }
}

/// Лёгкая проверка при опросе статуса, без запуска PowerShell и изменения правил.
#[cfg(windows)]
fn firewall_profiles() -> windows::core::Result<(i32, i32)> {
    use windows::Win32::NetworkManagement::WindowsFirewall::*;
    use windows::Win32::System::Com::*;
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
    // COM-объект живёт на вызвавшем потоке и освобождается до CoUninitialize.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let _apartment = Apartment;
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let current = policy.CurrentProfileTypes()?;
        let mut covered = 0;
        let group = windows::core::BSTR::from(GROUP);
        for profile in [NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC] {
            if policy.get_FirewallEnabled(profile)?.as_bool()
                && policy.get_DefaultOutboundAction(profile)? == NET_FW_ACTION_BLOCK
                && policy.IsRuleGroupEnabled(profile.0, &group)?.as_bool()
            {
                covered |= profile.0;
            }
        }
        Ok((current, covered))
    }
}

/// Экранирование строки для PowerShell в одинарных кавычках.
#[cfg_attr(not(windows), allow(dead_code))]
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Обёртка скрипта: вывод в UTF-8 (иначе русский текст ошибок приходит в
/// кодировке консоли и превращается в «�»), и каждая ошибка — одной строкой
/// `ERR:` с названием шага, на котором она случилась.
#[cfg_attr(not(windows), allow(dead_code))]
fn wrap_script(body: &str) -> String {
    format!(
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n\
         $ErrorActionPreference='Stop'\n\
         $step='запуск'\n\
         try {{\n{body}\n}} catch {{ [Console]::Out.WriteLine('ERR:' + $step + ': ' + $_.Exception.Message); exit 1 }}\n"
    )
}

/// Скрипт для `-EncodedCommand`: base64 от UTF-16LE. Так текст доходит до
/// PowerShell без искажений, что бы в нём ни было (кириллица, кавычки, пути).
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_command(script: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Текст из вывода PowerShell: UTF-8, а если не получилось — кодировка
/// консоли Windows для русского языка (CP866).
#[cfg_attr(not(windows), allow(dead_code))]
fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes
            .iter()
            .map(|&b| match b {
                0x00..=0x7F => b as char,
                0x80..=0xAF => char::from_u32(0x0410 + (b - 0x80) as u32).unwrap_or('?'),
                0xE0..=0xEF => char::from_u32(0x0440 + (b - 0xE0) as u32).unwrap_or('?'),
                0xF0 => 'Ё',
                0xF1 => 'ё',
                _ => '?',
            })
            .collect(),
    }
}

/// Путь в обычном виде. Tauri отдаёт пути с префиксом `\\?\` (например,
/// `\\?\C:\Program Files\Tunnelka\sing-box.exe`), а брандмауэр Windows такой
/// путь не принимает: «Приложение содержит недопустимые знаки».
#[cfg_attr(not(windows), allow(dead_code))]
fn plain_path(p: &str) -> String {
    let p = p.replace('/', "\\");
    if let Some(rest) = p.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = p.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        p
    }
}

/// Сеть CIDR без «лишних» битов адреса: 172.19.0.1/30 → 172.19.0.0/30.
/// Брандмауэр Windows принимает не все записи с битами узла.
#[cfg_attr(not(windows), allow(dead_code))]
fn network(cidr: &str) -> String {
    let Some((ip, bits)) = cidr.split_once('/') else { return cidr.to_string() };
    let Ok(bits) = bits.parse::<u32>() else { return cidr.to_string() };
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            format!("{}/{bits}", std::net::Ipv4Addr::from(u32::from(a) & mask))
        }
        Ok(std::net::IpAddr::V6(a)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            format!("{}/{bits}", std::net::Ipv6Addr::from(u128::from(a) & mask))
        }
        _ => cidr.to_string(),
    }
}

#[cfg(windows)]
fn run_ps(body: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let script = wrap_script(body);
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encode_command(&script),
        ])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| format!("не удалось запустить PowerShell: {e}"))?;
    let stdout = decode(&out.stdout);
    if out.status.success() {
        return Ok(stdout);
    }
    let err = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("ERR:").map(|e| e.trim().to_string()))
        .or_else(|| decode(&out.stderr).lines().map(str::trim).find(|l| !l.is_empty()).map(String::from))
        .unwrap_or_else(|| format!("код {}", out.status.code().unwrap_or(-1)));
    Err(format!("брандмауэр Windows: {err}"))
}

/// Включает kill switch. `programs` — исполняемые файлы, которым разрешён прямой
/// выход в интернет (ядра и само приложение). Повторный вызов безопасен.
#[cfg(windows)]
pub fn enable(data: &Path, programs: &[PathBuf], tun_cidrs: &[&str]) -> Result<Vec<String>, String> {
    let state = state_file(data);
    let mut script = String::new();
    script += &format!("$g={}\n", ps_quote(GROUP));
    // Без службы брандмауэра правила не применить — понятная ошибка вместо загадочной.
    script += "$step='служба брандмауэра'\n\
               $svc = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue\n\
               if (-not $svc -or $svc.Status -ne 'Running') { throw 'служба «Брандмауэр Защитника Windows» (MpsSvc) не запущена — возможно, её отключил сторонний антивирус' }\n";
    // Исходную политику сохраняем только один раз, иначе запишем свою же блокировку.
    if !state.exists() {
        script += "$step='сохранение настроек брандмауэра'\n";
        script += &format!(
            "Get-NetFirewallProfile | Select-Object Name,@{{n='Out';e={{$_.DefaultOutboundAction.ToString()}}}},@{{n='On';e={{[bool]$_.Enabled}}}} | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath {}\n",
            ps_quote(&state.to_string_lossy())
        );
    }
    script += "$step='удаление старых правил'\n";
    script += "Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n";
    let rule = |name: &str, extra: &str| {
        format!(
            "$step={}\nNew-NetFirewallRule -DisplayName {} -Group $g -Direction Outbound -Action Allow {extra} | Out-Null\n",
            ps_quote(&format!("правило «{name}»")),
            ps_quote(&format!("Tunnelka: {name}"))
        )
    };
    // Правила-помощники: если брандмауэр какое-то из них не примет, kill switch
    // всё равно включается (петлевые адреса Windows и так не блокирует; IPv6-адрес
    // ::1 в правилах брандмауэр вообще не принимает).
    let optional = |name: &str, extra: &str| {
        format!(
            "try {{ New-NetFirewallRule -DisplayName {} -Group $g -Direction Outbound -Action Allow {extra} | Out-Null }} catch {{ }}\n",
            ps_quote(&format!("Tunnelka: {name}"))
        )
    };
    script += &optional("loopback", "-RemoteAddress 127.0.0.0/8");
    script += &rule("local network", "-RemoteAddress LocalSubnet");
    script += &optional("DHCP", "-Protocol UDP -RemotePort 67,547");
    if !tun_cidrs.is_empty() {
        let list = tun_cidrs.iter().map(|c| ps_quote(&network(c))).collect::<Vec<_>>().join(",");
        script += &rule("TUN", &format!("-LocalAddress {list}"));
    }
    for p in programs.iter().filter(|p| p.exists()) {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        script += &rule(&name, &format!("-Program {}", ps_quote(&plain_path(&p.to_string_lossy()))));
    }
    // Ядро отправляет свои соединения мимо TUN через физический адаптер
    // (IP_UNICAST_IF). Такие соединения Windows при повторной проверке
    // записывает на «System», а не на sing-box.exe, и правило по программе к ним
    // не применяется — без этого разрешения ядро не может выйти к серверу.
    // Соединения остальных программ остаются за ними и блокируются как раньше.
    script += &rule("System", "-Program System");
    script += "$step='блокировка исходящих соединений'\n";
    script += "Set-NetFirewallProfile -All -DefaultOutboundAction Block\n";
    // Профили, где брандмауэр выключен: там блокировка не сработает.
    script += "Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name }\n";
    let out = run_ps(&script);
    if out.is_err() && state.exists() {
        let _ = disable(data);
    }
    Ok(out?
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Выключает kill switch и возвращает исходную политику брандмауэра.
#[cfg(windows)]
pub fn disable(data: &Path) -> Result<(), String> {
    let state = state_file(data);
    if !state.exists() {
        return Ok(());
    }
    // Не удаляем снимок при ошибке восстановления. Можно повторить снятие блокировки.
    let script = format!(
        "$step='снятие блокировки'\n\
         $s = Get-Content -Raw -LiteralPath {} | ConvertFrom-Json\n\
         if (-not $s) {{ throw 'нет сохранённой политики' }}\n\
         foreach ($p in @($s)) {{ Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.Out }}\n\
         Get-NetFirewallRule -Group {} -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n",
        ps_quote(&state.to_string_lossy()),
        ps_quote(GROUP)
    );
    run_ps(&script)?;
    std::fs::remove_file(&state).map_err(|e| e.to_string())
}

/// Диагностика: что сейчас в брандмауэре. Строки пишутся в журнал приложения,
/// чтобы по ним можно было понять, почему kill switch мешает подключению.
#[cfg(windows)]
pub fn diagnose() -> Vec<String> {
    let mut script = String::new();
    script += &format!("$g={}\n", ps_quote(GROUP));
    script += "$ErrorActionPreference='Continue'\n\
        Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { \"profile $($_.Name): enabled=$($_.Enabled) out=$($_.DefaultOutboundAction) in=$($_.DefaultInboundAction) localRules=$($_.AllowLocalFirewallRules)\" }\n\
        Get-NetConnectionProfile | ForEach-Object { \"network $($_.InterfaceAlias): $($_.NetworkCategory)\" }\n\
        $rules = @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue)\n\
        \"rules in store: $($rules.Count)\"\n\
        foreach ($r in $rules) { $a = $r | Get-NetFirewallApplicationFilter; $d = $r | Get-NetFirewallAddressFilter; \"rule $($r.DisplayName): enabled=$($r.Enabled) action=$($r.Action) profile=$($r.Profile) status=$($r.PrimaryStatus) program=$($a.Program) local=$($d.LocalAddress -join ',') remote=$($d.RemoteAddress -join ',')\" }\n\
        $act = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $g })\n\
        \"rules active: $($act.Count)\"\n\
        $blk = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue)\n\
        \"outbound block rules: $($blk.Count)\"\n\
        $blk | Select-Object -First 12 | ForEach-Object { \"block $($_.DisplayName) [$($_.PolicyStoreSourceType)]\" }\n\
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | ForEach-Object { \"third-party firewall: $($_.displayName)\" }\n\
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { \"antivirus: $($_.displayName)\" }\n";
    match run_ps(&script) {
        Ok(out) => out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(),
        Err(e) => vec![format!("диагностика не удалась: {e}")],
    }
}

#[cfg(not(windows))]
pub fn diagnose() -> Vec<String> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn enable(_data: &Path, _programs: &[PathBuf], _tun: &[&str]) -> Result<Vec<String>, String> {
    Err("kill switch доступен только в Windows".into())
}

#[cfg(not(windows))]
pub fn disable(data: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(state_file(data));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_live_coverage_and_profile_changes() {
        use super::{coverage, protection, Protection::*};
        assert_eq!(protection(false, false, false, false), Off);
        assert_eq!(protection(false, true, true, false), Unverified);
        assert_eq!(protection(false, true, false, false), Failed);
        assert_eq!(protection(true, true, false, true), Failed);
        assert_eq!(coverage(0, 7), Unverified);
        assert_eq!(coverage(8, 7), Unverified);
        assert_eq!(coverage(2, 7), Active);
        assert_eq!(coverage(2, 3), Partial);
        assert_eq!(coverage(6, 3), Partial);
        assert_eq!(coverage(4, 3), Failed);
        assert_eq!(coverage(4, 7), Active);
    }

    #[test]
    fn helpers() {
        assert_eq!(super::network("172.19.0.1/30"), "172.19.0.0/30");
        assert_eq!(super::network("fdfe:dcba:9876::1/126"), "fdfe:dcba:9876::/126");
        // «Отказано» в CP866
        assert_eq!(super::decode(&[0x8E, 0xE2, 0xAA, 0xA0, 0xA7, 0xA0, 0xAD, 0xAE]), "Отказано");
        assert_eq!(super::decode("ок".as_bytes()), "ок");
        assert!(super::wrap_script("x").contains("UTF8"));
        assert_eq!(super::plain_path(r"\\?\C:\Program Files\Tunnelka\sing-box.exe"), r"C:\Program Files\Tunnelka\sing-box.exe");
        assert_eq!(super::plain_path(r"\\?\UNC\srv\share\a.exe"), r"\\srv\share\a.exe");
        assert_eq!(super::plain_path(r"C:\a\b.exe"), r"C:\a\b.exe");
        // «ab» в UTF-16LE = 61 00 62 00
        assert_eq!(super::encode_command("ab"), "YQBiAA==");
    }

    #[test]
    fn quoting() {
        assert_eq!(super::ps_quote("C:\\It's\\x.exe"), "'C:\\It''s\\x.exe'");
    }
}
