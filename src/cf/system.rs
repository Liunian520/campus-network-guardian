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

static REPLACED: AtomicBool = AtomicBool::new(false);
static SCOPE_CF: AtomicBool = AtomicBool::new(true);
static SCOPE_GITHUB: AtomicBool = AtomicBool::new(true);
static CURRENT: Mutex<Option<Arc<Service>>> = Mutex::new(None);
type Result<T> = std::result::Result<T, String>;

pub fn enabled() -> bool {
    CURRENT.lock().unwrap().is_some()
}
pub fn scope() -> (bool, bool) {
    (
        SCOPE_CF.load(Ordering::Relaxed),
        SCOPE_GITHUB.load(Ordering::Relaxed),
    )
}
pub fn set_scope(cf_on: bool, github_on: bool) -> Result<()> {
    SCOPE_CF.store(cf_on, Ordering::Relaxed);
    SCOPE_GITHUB.store(github_on, Ordering::Relaxed);
    let current = {
        let guard = CURRENT.lock().unwrap();
        guard.as_ref().map(|s| (s.cf_on, s.github_on))
    };
    let Some((prev_cf, prev_gh)) = current else {
        return Ok(());
    };
    if prev_cf == cf_on && prev_gh == github_on {
        return Ok(());
    }
    if !cf_on && !github_on {
        restore()
    } else {
        restore()?;
        start(cf_on, github_on)
    }
}
pub fn report() -> [String; 6] {
    let (cf_on, gh_on) = scope();
    let guard = CURRENT.lock().unwrap();
    if let Some(s) = guard.as_ref() {
        s.results.lock().unwrap().display(
            s.unresolved.load(Ordering::Relaxed),
            s.cf_on,
            s.github_on,
        )
    } else {
        report::off(REPLACED.load(Ordering::Relaxed), cf_on, gh_on)
    }
}
pub fn count() -> usize {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .map_or(0, |s| s.results.lock().unwrap().success)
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

fn option_text(id: INTERNET_PER_CONN) -> Result<String> {
    let mut option = INTERNET_PER_CONN_OPTIONW {
        dwOption: id,
        Value: INTERNET_PER_CONN_OPTIONW_0 {
            pszValue: null_mut(),
        },
    };
    let mut size = std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size,
        pszConnection: null_mut(),
        dwOptionCount: 1,
        dwOptionError: 0,
        pOptions: &mut option,
    };
    unsafe {
        if InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            std::ptr::addr_of_mut!(list).cast(),
            &mut size,
        ) == 0
        {
            return Err(format!("无法读取代理规则，{}", io::Error::last_os_error()));
        }
        let p = option.Value.pszValue;
        if p.is_null() {
            return Ok(String::new());
        }
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        GlobalFree(p.cast());
        Ok(value)
    }
}

fn upstream_for_flags(flags: u32) -> Result<Option<Upstream>> {
    if flags & PROXY_TYPE_PROXY == 0 {
        return Ok(None);
    }
    Upstream::parse(
        &option_text(INTERNET_PER_CONN_PROXY_SERVER)?,
        &option_text(INTERNET_PER_CONN_PROXY_BYPASS)?,
    )
    .map(Some)
}

#[cfg(test)]
pub(super) fn manual_proxy_for_test() -> Option<Upstream> {
    upstream_for_flags(settings(None).unwrap().0).unwrap()
}

fn active(old: u32) -> u32 {
    PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | (old & PROXY_TYPE_PROXY)
}
// WinINet retains the last PAC address even when the script switch is off.
fn available(flags: u32) -> bool {
    flags & !(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT | PROXY_TYPE_PROXY) == 0
}

// If a proxy client replaces our PAC, never overwrite its script. When the
// manual endpoint changes, detach the old listener before recomputing the PAC.
pub fn poll() -> Result<()> {
    let Some(service) = CURRENT.lock().unwrap().clone() else {
        return Ok(());
    };
    let (flags, url) = settings(None)?;
    let current = upstream_for_flags(flags);
    let changed = current.as_ref().ok() != Some(&service.upstream);
    let owned = url == service.url && flags & PROXY_TYPE_AUTO_PROXY_URL != 0;
    if owned && !changed {
        return Ok(());
    }
    restore()?;
    if changed && (owned || available(flags)) {
        current?;
        let (cf_on, gh_on) = scope();
        if cf_on || gh_on {
            start(cf_on, gh_on)?;
        }
    } else {
        REPLACED.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn restore_flags(old: u32, ours: &str, flags: u32, url: &str) -> Option<u32> {
    if url != ours || !ours.starts_with("http://127.0.0.1:") || !available(old) {
        return None;
    }
    // Only remove our PAC flag when the user has independently changed flags.
    Some(if flags == active(old) {
        old
    } else {
        flags & !PROXY_TYPE_AUTO_PROXY_URL
    })
}

// A dormant PAC URL may contain a token. Keep the recovery file bound to
// the current Windows account and continue to accept legacy two-field files.
fn protect(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| "代理恢复记录过大")?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(format!(
                "无法处理代理恢复记录，{}",
                io::Error::last_os_error()
            ));
        }
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(bytes)
    }
}

fn decode(data: &[u8]) -> Result<(u32, String, String)> {
    if let Ok((flags, ours)) = serde_json::from_slice::<(u32, String)>(data) {
        return Ok((flags, ours, String::new()));
    }
    serde_json::from_slice(&protect(data, false)?)
        .map_err(|_| "代理恢复记录损坏，请检查 Windows 代理设置".into())
}

pub fn restore() -> Result<()> {
    let path = marker()?;
    match fs::read(&path) {
        Ok(data) => {
            let (old, ours, previous) = decode(&data)?;
            let (flags, url) = settings(None)?;
            if let Some(next) = restore_flags(old, &ours, flags, &url) {
                settings(Some((next, &previous)))?;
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
    let (cf_on, gh_on) = scope();
    start(cf_on, gh_on)
}

fn start(cf_on: bool, github_on: bool) -> Result<()> {
    if !cf_on && !github_on {
        return Err("请至少勾选一项优选范围（Cloudflare 或 GitHub）。".into());
    }
    restore()?;
    let (old, previous) = settings(None)?;
    if !available(old) {
        return Err("已有其他代理脚本，已保留原设置。共存模式支持本机手动 HTTP 代理。".into());
    }
    let upstream = upstream_for_flags(old)?;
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
    let record = if previous.is_empty() {
        serde_json::to_vec(&(old, &url)).unwrap()
    } else {
        protect(&serde_json::to_vec(&(old, &url, &previous)).unwrap(), true)?
    };
    fs::write(&path, record).map_err(|e| e.to_string())?;
    let service = Arc::new(Service {
        url: url.clone(),
        upstream,
        cf_on,
        github_on,
        ..Service::default()
    });
    service.listen(listener, route).map_err(|e| e.to_string())?;
    let unchanged = settings(None).and_then(|(flags, script)| {
        Ok(flags == old && script == previous && upstream_for_flags(flags)? == service.upstream)
    });
    if !matches!(unchanged, Ok(true)) {
        service.close();
        return Err("代理设置正在变化，请稍后重新开启。".into());
    }
    if let Err(e) = settings(Some((active(old), &url))) {
        service.close();
        return Err(e);
    }
    REPLACED.store(false, Ordering::Relaxed);
    *CURRENT.lock().unwrap() = Some(service);
    let mask = PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_PROXY;
    if !matches!(settings(None),Ok((flags,actual)) if flags & mask == active(old) & mask && actual == url)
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
        assert!(available(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT));
        assert!(available(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY));
        assert!(!available(active(0)));
        assert!(!available(active(PROXY_TYPE_PROXY)));
    }
    #[test]
    fn inactive_url_recovery_and_legacy_files() {
        let old = (
            3u32,
            String::from("http://127.0.0.1:1234/guardian.pac"),
            String::from("http://127.0.0.1:9876/old.pac?token=private"),
        );
        let data = protect(&serde_json::to_vec(&old).unwrap(), true).unwrap();
        assert!(!String::from_utf8_lossy(&data).contains("private"));
        assert_eq!(decode(&data).unwrap(), old);
        assert_eq!(
            decode(br#"[3,"ours"]"#).unwrap(),
            (3, "ours".into(), String::new())
        );
    }
    #[test]
    fn restore_only_owned_pac_and_keep_external_changes() {
        let ours = "http://127.0.0.1:12345/guardian-test.pac";
        let old = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_DETECT;
        assert_eq!(restore_flags(old, ours, active(old), ours), Some(old));
        assert_eq!(
            restore_flags(old, ours, active(0), ours),
            Some(PROXY_TYPE_DIRECT)
        );
        assert_eq!(
            restore_flags(0, ours, active(old), ours),
            Some(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY)
        );
        assert_eq!(
            restore_flags(old, ours, active(old), "http://other/proxy.pac"),
            None
        );
        assert_eq!(restore_flags(old, ours, PROXY_TYPE_DIRECT, ""), None);
    }
    #[test]
    fn read_windows_options_without_writing() {
        settings(None).unwrap();
    }

    #[test]
    fn scope_updates_cleanly_while_disabled() {
        assert!(!enabled());
        set_scope(false, true).unwrap();
        assert_eq!(scope(), (false, true));
        assert!(report()[2].contains("GitHub"));
        set_scope(true, true).unwrap();
        assert_eq!(scope(), (true, true));
        assert!(report()[2].contains("Cloudflare 与 GitHub"));
    }

    #[test]
    #[ignore = "temporarily enables the current user's PAC; run explicitly on a test desktop"]
    fn live_toggle_restore() {
        if std::env::var("CNG_TEST_PAC").as_deref() != Ok("1") {
            return;
        }
        assert!(!marker().unwrap().exists());
        let before = settings(None).unwrap();
        assert!(available(before.0));
        let proxy = upstream_for_flags(before.0).unwrap();
        assert!(proxy.is_some());
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = restore();
            }
        }
        let cleanup = Cleanup;

        toggle().unwrap();
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(600));
            let (flags, url) = settings(None).unwrap();
            assert_eq!(flags, active(before.0));
            assert!(url.starts_with("http://127.0.0.1:"));
            poll().unwrap();
            assert!(enabled());
            assert!(upstream_for_flags(flags).unwrap() == proxy);
        }
        if std::env::var("CNG_TEST_PAC_HTTPS").as_deref() == Ok("1") {
            let initial = count();
            for (host, path) in [
                ("www.cloudflare.com", "/cdn-cgi/trace"),
                ("cdnjs.cloudflare.com", "/"),
                ("www.microsoft.com", "/"),
            ] {
                let response =
                    crate::winhttp::get(host, path, "", Duration::from_secs(15)).unwrap();
                eprintln!("{host} HTTP {} {:?}", response.status, report());
                assert!((200..400).contains(&response.status));
            }
            assert!(count() >= initial + 2);
        }
        drop(cleanup);
        assert!(
            settings(None).unwrap() == before,
            "previous PAC settings were not restored"
        );
        assert!(upstream_for_flags(before.0).unwrap() == proxy);
    }
}
