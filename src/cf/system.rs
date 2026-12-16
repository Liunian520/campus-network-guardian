use super::*;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    Networking::WinInet::*,
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH},
};

static DESIRED_ENABLED: AtomicBool = AtomicBool::new(true);
static REPLACED: AtomicBool = AtomicBool::new(false);
static SCOPE_CF: AtomicBool = AtomicBool::new(true);
static SCOPE_GITHUB: AtomicBool = AtomicBool::new(true);
static RACE_UPSTREAM: AtomicBool = AtomicBool::new(false);
static CF_ANYCAST_POOL: AtomicBool = AtomicBool::new(false);
static CURRENT: Mutex<Option<Arc<Service>>> = Mutex::new(None);
type Result<T> = std::result::Result<T, String>;

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prefs {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    cf_on: bool,
    #[serde(default = "default_true")]
    github_on: bool,
    #[serde(default)]
    race_upstream: bool,
    #[serde(default)]
    cf_anycast_pool: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            enabled: true,
            cf_on: true,
            github_on: true,
            race_upstream: false,
            cf_anycast_pool: false,
        }
    }
}

impl Prefs {
    fn should_auto_start(self) -> bool {
        self.enabled && (self.cf_on || self.github_on)
    }
}

pub fn enabled() -> bool {
    CURRENT.lock().unwrap().is_some()
}
pub fn scope() -> (bool, bool) {
    (
        SCOPE_CF.load(Ordering::Relaxed),
        SCOPE_GITHUB.load(Ordering::Relaxed),
    )
}
pub fn race_upstream() -> bool {
    RACE_UPSTREAM.load(Ordering::Relaxed)
}
pub fn set_race_upstream(enabled: bool) {
    RACE_UPSTREAM.store(enabled, Ordering::Relaxed);
    persist_prefs();
}
pub fn cf_anycast_pool() -> bool {
    CF_ANYCAST_POOL.load(Ordering::Relaxed)
}
pub fn set_cf_anycast_pool(enabled: bool) {
    CF_ANYCAST_POOL.store(enabled, Ordering::Relaxed);
    persist_prefs();
}
pub fn exit_latencies() -> (Option<u64>, Option<u64>) {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .map_or((None, None), |s| s.planner.lock().unwrap().exit_latencies())
}
pub fn set_scope(cf_on: bool, github_on: bool) -> Result<()> {
    SCOPE_CF.store(cf_on, Ordering::Relaxed);
    SCOPE_GITHUB.store(github_on, Ordering::Relaxed);
    let current = {
        let guard = CURRENT.lock().unwrap();
        guard.as_ref().map(|s| (s.cf_on, s.github_on))
    };
    let Some((prev_cf, prev_gh)) = current else {
        if !cf_on && !github_on {
            DESIRED_ENABLED.store(false, Ordering::Relaxed);
        }
        persist_prefs();
        return Ok(());
    };
    if prev_cf == cf_on && prev_gh == github_on {
        persist_prefs();
        return Ok(());
    }
    if !cf_on && !github_on {
        restore()?;
        DESIRED_ENABLED.store(false, Ordering::Relaxed);
        persist_prefs();
        Ok(())
    } else {
        restore()?;
        let res = start(cf_on, github_on);
        persist_prefs();
        res
    }
}
pub fn refreshing() -> bool {
    CURRENT
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.refreshing.load(Ordering::Relaxed))
}
pub fn refresh() -> Result<()> {
    let Some(service) = CURRENT.lock().unwrap().clone() else {
        return Err("请先开启网络优选，再执行刷新测速。".into());
    };
    if service.refreshing.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let worker_svc = Arc::clone(&service);
    thread::Builder::new()
        .name("cf-refresh".into())
        .spawn(move || {
            worker_svc.run_manual_refresh();
        })
        .map_err(|e| {
            service.refreshing.store(false, Ordering::Release);
            format!("无法启动测速任务：{e}")
        })?;
    Ok(())
}
pub fn report() -> [String; 6] {
    let (cf_on, gh_on) = scope();
    let guard = CURRENT.lock().unwrap();
    if let Some(s) = guard.as_ref() {
        let (done, mut lines) = {
            let results = s.results.lock().unwrap();
            (
                results.completed(),
                results.display(s.unresolved.load(Ordering::Relaxed), s.cf_on, s.github_on),
            )
        };
        if s.refreshing.load(Ordering::Relaxed) {
            let note = "正在刷新 DNS 与候选线路测速…";
            if done == 0 {
                lines[2] = note.into();
            } else {
                lines[2] = format!("{}\r\n{note}", lines[2]);
            }
        } else if let Some((at, summary)) = s.last_refresh.lock().unwrap().as_ref() {
            if at.elapsed() < Duration::from_secs(20) {
                if done == 0 {
                    lines[2] = summary.clone();
                } else {
                    lines[2] = format!("{}\r\n{summary}", lines[2]);
                }
            }
        }
        lines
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

fn prefs_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("LOCALAPPDATA"))
        .map(|p| PathBuf::from(p).join("CampusNetworkGuardian/cf-prefs.json"))
}

fn load_prefs_from(path: &Path) -> Prefs {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_prefs_to(path: &Path, prefs: Prefs) -> Result<()> {
    let parent = path.parent().ok_or("配置目录无效")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let data = serde_json::to_vec(&prefs).map_err(|e| e.to_string())?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, data).map_err(|e| e.to_string())?;
    let from: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let moved = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(&temp);
        return Err(format!("无法保存网络优选偏好，{err}"));
    }
    Ok(())
}

fn current_prefs() -> Prefs {
    Prefs {
        enabled: DESIRED_ENABLED.load(Ordering::Relaxed),
        cf_on: SCOPE_CF.load(Ordering::Relaxed),
        github_on: SCOPE_GITHUB.load(Ordering::Relaxed),
        race_upstream: RACE_UPSTREAM.load(Ordering::Relaxed),
        cf_anycast_pool: CF_ANYCAST_POOL.load(Ordering::Relaxed),
    }
}

fn persist_prefs() {
    let prefs = current_prefs();
    #[cfg(not(test))]
    if let Some(path) = prefs_path() {
        let _ = save_prefs_to(&path, prefs);
    }
    #[cfg(test)]
    let _ = prefs;
}

pub fn startup() {
    let prefs = prefs_path()
        .map(|p| load_prefs_from(&p))
        .unwrap_or_default();
    DESIRED_ENABLED.store(prefs.enabled, Ordering::Relaxed);
    SCOPE_CF.store(prefs.cf_on, Ordering::Relaxed);
    SCOPE_GITHUB.store(prefs.github_on, Ordering::Relaxed);
    RACE_UPSTREAM.store(prefs.race_upstream, Ordering::Relaxed);
    CF_ANYCAST_POOL.store(prefs.cf_anycast_pool, Ordering::Relaxed);
    if prefs.should_auto_start() {
        // Silently skip if another PAC script already owns Windows proxy settings.
        let _ = start(prefs.cf_on, prefs.github_on);
    }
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
        restore()?;
        DESIRED_ENABLED.store(false, Ordering::Relaxed);
        persist_prefs();
        return Ok(());
    }
    let (cf_on, gh_on) = scope();
    start(cf_on, gh_on)?;
    DESIRED_ENABLED.store(true, Ordering::Relaxed);
    persist_prefs();
    Ok(())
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
    fn prefs_default_when_missing_corrupt_or_partial() {
        let dir =
            std::env::temp_dir().join(format!("cng-prefs-test-{}-defaults", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert_eq!(load_prefs_from(&missing), Prefs::default());

        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, b"{not valid json").unwrap();
        assert_eq!(load_prefs_from(&corrupt), Prefs::default());

        let empty_obj = dir.join("empty.json");
        fs::write(&empty_obj, b"{}").unwrap();
        assert_eq!(load_prefs_from(&empty_obj), Prefs::default());

        let partial = dir.join("partial.json");
        fs::write(&partial, br#"{"enabled":false}"#).unwrap();
        assert_eq!(
            load_prefs_from(&partial),
            Prefs {
                enabled: false,
                cf_on: true,
                github_on: true,
                race_upstream: false,
                cf_anycast_pool: false,
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_round_trip_atomic_save_and_overwrite() {
        let dir =
            std::env::temp_dir().join(format!("cng-prefs-test-{}-roundtrip", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("cf-prefs.json");

        let first = Prefs {
            enabled: false,
            cf_on: false,
            github_on: true,
            race_upstream: true,
            cf_anycast_pool: true,
        };
        save_prefs_to(&path, first).unwrap();
        assert!(!path.with_extension("json.tmp").exists());
        assert_eq!(load_prefs_from(&path), first);

        let second = Prefs {
            enabled: true,
            cf_on: true,
            github_on: false,
            race_upstream: false,
            cf_anycast_pool: false,
        };
        save_prefs_to(&path, second).unwrap();
        assert!(!path.with_extension("json.tmp").exists());
        assert_eq!(load_prefs_from(&path), second);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_should_auto_start_matrix() {
        for (enabled, cf_on, github_on, expected) in [
            (true, true, true, true),
            (true, true, false, true),
            (true, false, true, true),
            (true, false, false, false),
            (false, true, true, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, false),
        ] {
            let prefs = Prefs {
                enabled,
                cf_on,
                github_on,
                race_upstream: false,
                cf_anycast_pool: false,
            };
            assert_eq!(prefs.should_auto_start(), expected, "case {prefs:?}");
        }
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
