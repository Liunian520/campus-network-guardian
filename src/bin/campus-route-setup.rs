#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[path = "../startup_route_install.rs"]
mod startup_route_install;
#[path = "../startup_route_worker.rs"]
mod startup_route_worker;

use campus_network_guardian::{network::NetworkIdentity, route_owner::RouteOwner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::{w, GUID},
    Win32::{
        Foundation::{
            CloseHandle, LocalFree, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY,
            TOKEN_USER,
        },
        System::{
            Com::{
                CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
                COINIT_DISABLE_OLE1DDE,
            },
            RemoteDesktop::{
                WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfo, WTSINFOW,
                WTS_CURRENT_SESSION,
            },
            Threading::{
                GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenProcess,
                OpenProcessToken, QueryFullProcessImageNameW, WaitForSingleObject,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            },
        },
        UI::{
            Shell::{
                FOLDERID_ProgramFiles, FOLDERID_RoamingAppData, IsUserAnAdmin,
                SHGetKnownFolderPath, ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC,
                SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::{
                MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, SW_SHOWNORMAL,
            },
        },
    },
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoutesConfig {
    pub wifi: NetworkIdentity,
    pub ethernet: NetworkIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    RequestSetup,
    RequestAppSetup,
    RequestRemoval,
    Enroll(u32),
    EnrollForApp(u32),
    Remove(u32),
    Run,
}

fn parse_mode(args: &[OsString]) -> Result<Mode, ()> {
    match args {
        [] => Ok(Mode::RequestSetup),
        [mode] if mode == "--from-app" => Ok(Mode::RequestAppSetup),
        [mode] if mode == "--run" => Ok(Mode::Run),
        [mode] if mode == "--remove" => Ok(Mode::RequestRemoval),
        [mode, parent] => {
            let pid = parent
                .to_str()
                .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|pid| *pid != 0)
                .ok_or(())?;
            match mode.to_str() {
                Some("--enroll") => Ok(Mode::Enroll(pid)),
                Some("--enroll-for-app") => Ok(Mode::EnrollForApp(pid)),
                Some("--remove-enrolled") => Ok(Mode::Remove(pid)),
                _ => Err(()),
            }
        }
        _ => Err(()),
    }
}

fn select_routes(bytes: &[u8]) -> io::Result<RoutesConfig> {
    #[derive(Deserialize)]
    struct SavedSelection {
        identity: NetworkIdentity,
        secondary_identity: NetworkIdentity,
        http_acknowledged: bool,
    }

    let saved: SavedSelection =
        serde_json::from_slice(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    if !saved.http_acknowledged {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let (wifi, ethernet) = if saved.identity.ssid.is_some() {
        (saved.identity, saved.secondary_identity)
    } else {
        (saved.secondary_identity, saved.identity)
    };
    let config = RoutesConfig { wifi, ethernet };
    startup_route_worker::validate(&config)?;
    Ok(config)
}

fn read_selection() -> io::Result<RoutesConfig> {
    const MAX_BYTES: u64 = 16384;
    let path = known_folder(&FOLDERID_RoamingAppData)?
        .join("CampusNetworkGuardian")
        .join("config.json");
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    select_routes(&bytes)
}

fn matches_saved_selection(approved: &RoutesConfig, saved: io::Result<RoutesConfig>) -> bool {
    saved.is_ok_and(|saved| &saved == approved)
}

fn selection_is_current(approved: &RoutesConfig) -> bool {
    // Ordinary settings can only suspend this writer. Every route probe and
    // change still uses the separately approved Program Files identities.
    matches_saved_selection(approved, read_selection())
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn process_user(process: HANDLE) -> io::Result<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle::new(token)?;
    let mut bytes = 0;
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut bytes) };
    if (bytes as usize) < std::mem::size_of::<TOKEN_USER>() || bytes > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            data.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_text = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid = unsafe {
        let length = (0..256).find(|&index| *sid_text.add(index) == 0);
        let value = length
            .and_then(|length| {
                String::from_utf16(std::slice::from_raw_parts(sid_text, length)).ok()
            })
            .ok_or(io::ErrorKind::InvalidData);
        LocalFree(sid_text.cast());
        value?
    };
    Ok(sid)
}

pub(crate) fn user_sid() -> io::Result<String> {
    process_user(unsafe { GetCurrentProcess() })
}

fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut path = null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut path) };
    if result < 0 || path.is_null() {
        return Err(io::Error::other("Windows known folder unavailable"));
    }
    let value = unsafe {
        let length = (0..32768).find(|&index| *path.add(index) == 0);
        let value =
            length.map(|length| OsString::from_wide(std::slice::from_raw_parts(path, length)));
        CoTaskMemFree(path.cast());
        value
    };
    value
        .map(PathBuf::from)
        .ok_or(io::ErrorKind::InvalidData.into())
}

pub(crate) fn program_files() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

pub(crate) fn interactive_logon_time() -> io::Result<i64> {
    let mut buffer = null_mut();
    let mut length = 0;
    if unsafe {
        WTSQuerySessionInformationW(
            null_mut(),
            WTS_CURRENT_SESSION,
            WTSSessionInfo,
            &mut buffer,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if buffer.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let time = unsafe {
        let time = if length as usize >= std::mem::size_of::<WTSINFOW>() {
            std::ptr::addr_of!((*buffer.cast::<WTSINFOW>()).LogonTime).read_unaligned()
        } else {
            0
        };
        WTSFreeMemory(buffer.cast());
        time
    };
    if time <= 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(time)
}

pub(crate) fn runtime_payload() -> io::Result<(PathBuf, &'static str)> {
    let digest = option_env!("CNG_ROUTE_RUNTIME_SHA256")
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(io::ErrorKind::InvalidData)?;
    let source = std::env::current_exe()?
        .parent()
        .ok_or(io::ErrorKind::InvalidData)?
        .join("campus-route-runtime.exe");
    Ok((source, digest))
}

fn verify_payload() -> io::Result<()> {
    const MAX_BYTES: u64 = 32 * 1024 * 1024;
    let (source, digest) = runtime_payload()?;
    let mut data = Vec::new();
    File::open(source)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES
        || !format!("{:x}", Sha256::digest(data)).eq_ignore_ascii_case(digest)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid route runtime payload",
        ));
    }
    Ok(())
}

fn require_admin() -> io::Result<()> {
    if unsafe { IsUserAnAdmin() } == 0 {
        Err(io::ErrorKind::PermissionDenied.into())
    } else {
        Ok(())
    }
}

fn same_path(first: PathBuf, second: PathBuf) -> io::Result<bool> {
    let first = first.canonicalize()?;
    let second = second.canonicalize()?;
    Ok(first.as_os_str().eq_ignore_ascii_case(second.as_os_str()))
}

fn verify_parent(pid: u32) -> io::Result<OwnedHandle> {
    let parent = OwnedHandle::new(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    })?;
    if unsafe { WaitForSingleObject(parent.0, 0) } != WAIT_TIMEOUT
        || process_user(parent.0)? != user_sid()?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut image = vec![0u16; 32768];
    let mut length = image.len() as u32;
    if unsafe { QueryFullProcessImageNameW(parent.0, 0, image.as_mut_ptr(), &mut length) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let image = PathBuf::from(OsString::from_wide(&image[..length as usize]));
    if !same_path(image, std::env::current_exe()?)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(parent)
}

fn request_elevation(verb: &str) -> io::Result<()> {
    let executable = wide(std::env::current_exe()?.as_os_str());
    let arguments = wide(OsStr::new(&format!("{verb} {}", unsafe {
        GetCurrentProcessId()
    })));
    let com = unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    if com < 0 {
        return Err(io::Error::other("Windows elevation unavailable"));
    }
    let mut launch: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    launch.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = w!("runas");
    launch.lpFile = executable.as_ptr();
    launch.lpParameters = arguments.as_ptr();
    launch.nShow = SW_SHOWNORMAL;
    let launched = if unsafe { ShellExecuteExW(&mut launch) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        OwnedHandle::new(launch.hProcess)
    };
    unsafe { CoUninitialize() };
    let child = launched?;
    // Keep the same-user parent alive while the enrolled child verifies it.
    let finished = unsafe { WaitForSingleObject(child.0, u32::MAX) };
    if finished != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut code = 1;
    if unsafe { GetExitCodeProcess(child.0, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    match code {
        0 => Ok(()),
        3 => Err(io::ErrorKind::AlreadyExists.into()),
        _ => Err(io::ErrorKind::Interrupted.into()),
    }
}

fn notify(message: &str, success: bool) {
    let message = wide(OsStr::new(message));
    unsafe {
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            w!("校园网守护 · 登录后自动选路"),
            MB_OK
                | if success {
                    MB_ICONINFORMATION
                } else {
                    MB_ICONERROR
                },
        );
    }
}

fn enroll(config: &RoutesConfig, interactive: bool) -> io::Result<()> {
    startup_route_install::install(config)?;
    if interactive {
        notify(
            "已登记。无线优先、有线兜底将从下次登录 Windows 开始应用。",
            true,
        );
    }
    Ok(())
}

fn remove() -> io::Result<()> {
    startup_route_install::uninstall()?;
    notify("已取消登记，下次登录时独立路由组件将不再启动。", true);
    Ok(())
}

fn run_at_logon() -> io::Result<()> {
    require_admin()?;
    let path = startup_route_install::installation_path()?;
    if !same_path(std::env::current_exe()?, path)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let Some(config) = startup_route_install::installed_config()? else {
        return Ok(());
    };
    startup_route_worker::validate(&config)?;
    if let Some(_route_owner) = RouteOwner::try_acquire()? {
        startup_route_worker::run(config)?;
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let Ok(mode) = parse_mode(&std::env::args_os().skip(1).collect::<Vec<_>>()) else {
        return ExitCode::FAILURE;
    };
    if mode == Mode::Run {
        return if run_at_logon().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let interactive = !matches!(mode, Mode::RequestAppSetup | Mode::EnrollForApp(_));
    let result = match mode {
        Mode::RequestSetup | Mode::RequestAppSetup => read_selection().and_then(|config| {
            verify_payload().map_err(|_| io::Error::other("route runtime payload unavailable"))?;
            if require_admin().is_ok() {
                enroll(&config, interactive)
            } else if interactive {
                request_elevation("--enroll")
            } else {
                request_elevation("--enroll-for-app")
            }
        }),
        Mode::RequestRemoval => {
            if require_admin().is_ok() {
                remove()
            } else {
                request_elevation("--remove-enrolled")
            }
        }
        Mode::Enroll(pid) | Mode::EnrollForApp(pid) => require_admin().and_then(|()| {
            let _parent = verify_parent(pid)?;
            enroll(&read_selection()?, interactive)
        }),
        Mode::Remove(pid) => require_admin().and_then(|()| {
            let _parent = verify_parent(pid)?;
            remove()
        }),
        Mode::Run => unreachable!(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let cancelled = error.raw_os_error() == Some(ERROR_CANCELLED as i32);
            if !interactive {
                return match (cancelled, error.kind()) {
                    (true, _) => ExitCode::from(2),
                    (_, io::ErrorKind::AlreadyExists) => ExitCode::from(3),
                    _ => ExitCode::FAILURE,
                };
            }
            if error.kind() == io::ErrorKind::Interrupted {
                return ExitCode::FAILURE;
            }
            let message = if cancelled {
                "已取消管理员授权。"
            } else if error.kind() == io::ErrorKind::InvalidData && mode == Mode::RequestSetup {
                "请先在校园网守护中确认已保存 WHUT-ISP 和以太网两条线路。"
            } else if error.kind() == io::ErrorKind::AlreadyExists {
                "此 Windows 账号已有登录选路登记。"
            } else if matches!(mode, Mode::RequestRemoval | Mode::Remove(_)) {
                "暂时无法取消登记。组件运行期间保留当前线路，请在启动组件前取消登记。"
            } else {
                "未能登记登录后自动选路。请使用当前 Windows 账号授权。"
            };
            let detail = error.to_string();
            if let Some(stage) = detail.strip_prefix("Startup route operation failed: ") {
                notify(&format!("{message}\n登记步骤 {stage}"), false);
            } else {
                notify(message, false);
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reads this Windows logon session without making changes"]
    fn local_session_has_a_real_logon_timestamp() {
        assert!(interactive_logon_time().unwrap() > 0);
    }

    #[test]
    fn setup_and_scheduled_start_have_distinct_arguments() {
        let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(parse_mode(&args(&[])), Ok(Mode::RequestSetup));
        assert_eq!(
            parse_mode(&args(&["--from-app"])),
            Ok(Mode::RequestAppSetup)
        );
        assert_eq!(parse_mode(&args(&["--run"])), Ok(Mode::Run));
        assert_eq!(parse_mode(&args(&["--enroll", "42"])), Ok(Mode::Enroll(42)));
        assert_eq!(
            parse_mode(&args(&["--enroll-for-app", "42"])),
            Ok(Mode::EnrollForApp(42))
        );
        assert_eq!(parse_mode(&args(&["--remove"])), Ok(Mode::RequestRemoval));
        assert_eq!(
            parse_mode(&args(&["--remove-enrolled", "42"])),
            Ok(Mode::Remove(42))
        );
        assert!(parse_mode(&args(&["--run", "--enroll", "42"])).is_err());
        assert!(parse_mode(&args(&["--enroll", "0"])).is_err());
        assert!(parse_mode(&args(&["--enroll", "42", "other"])).is_err());
    }

    #[test]
    fn enrollment_selects_only_the_two_saved_whut_routes() {
        let data = br#"{
            "identity": {"adapter_id": "eth", "gateway": "10.0.0.1", "ssid": null},
            "secondary_identity": {"adapter_id": "wireless", "gateway": "10.0.1.1",
                "ssid": [87, 72, 85, 84, 45, 73, 83, 80]},
            "http_acknowledged": true,
            "username": "ignored"
        }"#;
        let routes = select_routes(data).unwrap();
        assert_eq!(routes.wifi.adapter_id, "wireless");
        assert_eq!(routes.ethernet.adapter_id, "eth");
        let data = String::from_utf8(data.to_vec()).unwrap();
        assert!(matches_saved_selection(
            &routes,
            select_routes(data.as_bytes())
        ));
        assert!(!matches_saved_selection(
            &routes,
            select_routes(data.replace("10.0.1.1", "10.0.1.2").as_bytes())
        ));
        assert!(!matches_saved_selection(&routes, select_routes(b"{}")));
        assert!(select_routes(data.replace("wireless", "eth").as_bytes()).is_err());
        assert!(select_routes(data.replace("73, 83, 80", "68, 79, 82").as_bytes()).is_err());
        assert!(select_routes(data.replace("true", "false").as_bytes()).is_err());
    }
}
