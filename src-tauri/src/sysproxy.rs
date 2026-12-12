//! Системный прокси Windows (режим «Системный прокси»).

pub const BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[cfg(windows)]
mod imp {
    use std::io::{self, ErrorKind};
    use std::sync::Mutex;
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::{RegKey, RegValue};

    use super::BYPASS;

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    struct PrevProxy {
        enabled: Option<RegValue>,
        server: Option<RegValue>,
        override_list: Option<RegValue>,
    }

    fn read(key: &RegKey, name: &str) -> io::Result<Option<RegValue>> {
        match key.get_raw_value(name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    impl PrevProxy {
        fn capture(key: &RegKey) -> io::Result<Self> {
            Ok(Self {
                enabled: read(key, "ProxyEnable")?,
                server: read(key, "ProxyServer")?,
                override_list: read(key, "ProxyOverride")?,
            })
        }

        fn restore(&self, key: &RegKey) -> io::Result<()> {
            for (name, value) in [
                ("ProxyServer", &self.server),
                ("ProxyOverride", &self.override_list),
                ("ProxyEnable", &self.enabled),
            ] {
                match value {
                    Some(v) => key.set_raw_value(name, v)?,
                    None => match key.delete_value(name) {
                        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                        _ => (),
                    },
                }
            }
            Ok(())
        }
    }

    static PREV: Mutex<Option<PrevProxy>> = Mutex::new(None);

    fn refresh() {
        use windows_sys::Win32::Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        };
        unsafe {
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
        }
    }

    pub fn set(port: u16) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(KEY).map_err(|e| e.to_string())?;
        let mut prev = PREV.lock().unwrap();
        if prev.is_none() {
            *prev = Some(PrevProxy::capture(&key).map_err(|e| e.to_string())?);
        }
        let result = key.set_value("ProxyServer", &format!("127.0.0.1:{port}"))
            .and_then(|_| key.set_value("ProxyOverride", &BYPASS))
            .and_then(|_| key.set_value("ProxyEnable", &1u32));
        if let Err(e) = result {
            let rollback = prev.as_ref().unwrap().restore(&key);
            refresh();
            if let Err(err) = rollback {
                return Err(format!("{e}; ошибка восстановления прокси: {err}"));
            }
            *prev = None;
            return Err(e.to_string());
        }
        refresh();
        Ok(())
    }

    pub fn unset() -> Result<(), String> {
        let mut prev = PREV.lock().unwrap();
        let Some(snapshot) = prev.as_ref() else { return Ok(()) };
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(KEY).map_err(|e| e.to_string())?;
        snapshot.restore(&key).map_err(|e| e.to_string())?;
        *prev = None;
        refresh();
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn set(_port: u16) -> Result<(), String> {
        Err("системный прокси настраивается автоматически только в Windows".into())
    }
    pub fn unset() -> Result<(), String> {
        Ok(())
    }
}

pub use imp::{set, unset};

#[cfg(test)]
mod tests {
    use super::BYPASS;

    fn matches_wininet(pattern: &str, host: &str) -> bool {
        if let Some(prefix) = pattern.strip_suffix('*') {
            host.starts_with(prefix)
        } else {
            pattern.eq_ignore_ascii_case(host)
        }
    }

    #[test]
    fn bypass_covers_only_rfc1918_172_range() {
        let entries: Vec<&str> = BYPASS.split(';').collect();
        assert!(!entries.contains(&"172.2*"));
        for second in 16..=31 {
            let ip = format!("172.{second}.1.1");
            assert!(entries.iter().any(|p| matches_wininet(p, &ip)), "{ip} must bypass proxy");
        }
        for public_ip in ["172.2.1.1", "172.15.1.1", "172.32.1.1", "172.217.16.14", "172.253.63.100"] {
            assert!(
                !entries.iter().any(|p| matches_wininet(p, public_ip)),
                "public IP {public_ip} must not bypass proxy"
            );
        }
    }
}
