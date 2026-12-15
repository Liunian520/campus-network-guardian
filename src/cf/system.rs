use super::*;
use std::{
    fs,
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    Networking::WinInet::*,
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
};

static CURRENT: Mutex<Option<Arc<Service>>> = Mutex::new(None);
type Result<T> = std::result::Result<T, String>;

pub fn enabled() -> bool {
    CURRENT.lock().unwrap().is_some()
}
pub fn latency() -> String {
    match CURRENT.lock().unwrap().as_ref() {
        Some(s) if s.tunnels.load(Ordering::Relaxed) > 0 => {
            format!("{} ms", s.last_ms.load(Ordering::Relaxed))
        }
        _ => "暂无数据".into(),
    }
}
pub fn count() -> usize {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .map_or(0, |s| s.tunnels.load(Ordering::Relaxed))
}

fn marker() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("CampusNetworkGuardian/cf-session.json"))
        .ok_or("无法定位本地配置目录".into())
}

// Query the UI flags so a temporarily unsuccessful WPAD lookup does not lose auto-detect.
fn settings(change: Option<(u32, &str)>) -> Result<(u32, String)> {
    let mut url: Vec<u16> = change
        .map_or("", |x| x.1)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: if change.is_some() {
                INTERNET_PER_CONN_FLAGS
            } else {
                INTERNET_PER_CONN_FLAGS_UI
            },
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                dwValue: change.map_or(0, |x| x.0),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: if change.is_some() {
                    url.as_mut_ptr()
                } else {
                    null_mut()
                },
            },
        },
    ];
    let mut size = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size,
        pszConnection: null_mut(),
        dwOptionCount: 2,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    let ptr = std::ptr::addr_of_mut!(list).cast();
    // WinINet owns the queried URL until GlobalFree. Set calls borrow our UTF-16 buffer.
    unsafe {
        if let Some((flags, value)) = change {
            if InternetSetOptionW(null(), INTERNET_OPTION_PER_CONNECTION_OPTION, ptr, size) == 0 {
                return Err(format!("无法设置系统代理，{}", io::Error::last_os_error()));
            }
            InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
            return Ok((flags, value.into()));
        }
        if InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            ptr,
            &mut size,
        ) == 0
        {
            return Err(format!("无法读取系统代理，{}", io::Error::last_os_error()));
        }
        let p = options[1].Value.pszValue;
        let mut value = String::new();
        if !p.is_null() {
            let mut len = 0;
            while *p.add(len) != 0 {
                len += 1;
            }
            value = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            GlobalFree(p.cast());
        }
        Ok((options[0].Value.dwValue, value))
    }
}

const ACTIVE: u32 = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;
fn available(flags: u32, url: &str) -> bool {
    flags & !(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT) == 0 && url.is_empty()
}

pub fn restore() -> Result<()> {
    let path = marker()?;
    match fs::read(&path) {
        Ok(data) => {
            let (old, ours): (u32, String) = serde_json::from_slice(&data)
                .map_err(|_| "代理恢复记录损坏，请检查 Windows 代理设置")?;
            let (flags, url) = settings(None)?;
            if url == ours && ours.starts_with("http://127.0.0.1:") && available(old, "") {
                let next = if flags == ACTIVE {
                    old
                } else {
                    flags & !PROXY_TYPE_AUTO_PROXY_URL
                };
                settings(Some((next, "")))?;
            }
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    if let Some(s) = CURRENT.lock().unwrap().take() {
        s.close();
    }
    Ok(())
}

pub fn toggle() -> Result<()> {
    if enabled() {
        return restore();
    }
    restore()?;
    let (old, url) = settings(None)?;
    if !available(old, &url) {
        return Err("检测到已有代理或配置脚本，已保留原设置，未启用优选。".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let mut token = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            token.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err("无法生成会话标识".into());
    }
    let route = format!("/guardian-{:032x}.pac", u128::from_le_bytes(token));
    let url = format!("http://{addr}{route}");
    let path = marker()?;
    fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    fs::write(&path, serde_json::to_vec(&(old, &url)).unwrap()).map_err(|e| e.to_string())?;
    let service = Arc::new(Service::default());
    service.listen(listener, route).map_err(|e| e.to_string())?;
    if let Err(e) = settings(Some((ACTIVE, &url))) {
        service.close();
        return Err(e);
    }
    *CURRENT.lock().unwrap() = Some(service);
    if !matches!(settings(None),Ok((flags,actual)) if flags & PROXY_TYPE_AUTO_PROXY_URL != 0 && actual == url)
    {
        restore()?;
        return Err("Windows 未启用本机代理脚本，请检查代理设置或系统策略。".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protect_existing_proxy() {
        assert!(available(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT, ""));
        assert!(!available(ACTIVE, ""));
        assert!(!available(PROXY_TYPE_PROXY, ""));
        assert!(!available(PROXY_TYPE_DIRECT, "http://example.org/script"));
    }
    #[test]
    fn read_windows_options_without_writing() {
        settings(None).unwrap();
    }
}
