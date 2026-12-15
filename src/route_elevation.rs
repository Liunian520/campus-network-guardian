use crate::update::handoff::{
    check, current_user_event, current_user_sid, process_has_current_user, wide, Handle,
};
use crate::windows_ui::RouteAuthorization;
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
            WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        Storage::FileSystem::FILE_SHARE_READ,
        System::{
            Com::{
                CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
                COINIT_DISABLE_OLE1DDE,
            },
            Threading::{
                GetCurrentProcessId, OpenEventW, OpenProcess, QueryFullProcessImageNameW, SetEvent,
                WaitForMultipleObjects, WaitForSingleObject, EVENT_MODIFY_STATE,
                PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                SYNCHRONIZATION_SYNCHRONIZE,
            },
        },
        UI::{
            Shell::{
                FOLDERID_ProgramFiles, IsUserAnAdmin, SHGetKnownFolderPath, ShellExecuteExW,
                SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
};

const ARGUMENT: &str = "--route-elevation";
const READY_TIMEOUT_MS: u32 = 15_000;
const COMMIT_TIMEOUT_MS: u32 = 20_000;
const EXIT_TIMEOUT_MS: u32 = 30_000;
const SETUP_NAME: &str = "campus-route-setup.exe";
const PAYLOAD_NAME: &str = "campus-route-runtime.exe";
const LAUNCHER_SHA256: Option<&str> = option_env!("CNG_ROUTE_LAUNCHER_SHA256");

pub(crate) fn bundled_setup() -> Option<PathBuf> {
    LAUNCHER_SHA256?;
    let current = std::env::current_exe().ok()?;
    let directory = current.parent()?;
    let launcher = directory.join(SETUP_NAME);
    (launcher.is_file() || directory.join(PAYLOAD_NAME).is_file()).then_some(launcher)
}

fn enrollment_present(status: io::Result<bool>) -> io::Result<bool> {
    match status {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => Ok(true),
        Err(error)
            if [ERROR_FILE_NOT_FOUND as i32, ERROR_PATH_NOT_FOUND as i32]
                .into_iter()
                .any(|code| error.raw_os_error() == Some(code)) =>
        {
            Ok(false)
        }
        other => other,
    }
}

pub(crate) fn enrollment_exists() -> io::Result<bool> {
    let mut path = null_mut();
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path) };
    if result < 0 || path.is_null() {
        return Err(io::Error::other("Windows Program Files unavailable"));
    }
    let program_files = unsafe {
        let length = (0..).take_while(|&index| *path.add(index) != 0).count();
        let result = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
            path, length,
        )));
        CoTaskMemFree(path.cast());
        result
    };
    let protected_runtime = program_files
        .join("CampusNetworkGuardianRoutes")
        .join(current_user_sid()?)
        .join("route-guardian.exe");
    // An ordinary user cannot inspect the registered worker. Access denied at
    // the SID-specific protected path also recognizes the standalone setup.
    enrollment_present(fs::symlink_metadata(protected_runtime).map(|attrs| attrs.is_file()))
}

fn same_launcher(mut bytes: impl Read, expected: &str) -> io::Result<bool> {
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let mut hasher = Sha256::new();
    let length = io::copy(&mut bytes.by_ref().take(MAX_BYTES + 1), &mut hasher)?;
    Ok(length <= MAX_BYTES && format!("{:x}", hasher.finalize()) == expected)
}

fn enroll_bundled(launcher: &Path) -> Result<RouteAuthorization, &'static str> {
    let unavailable = "无法验证登录选路组件，请重新安装当前版本。";
    let expected = LAUNCHER_SHA256.ok_or(unavailable)?;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(launcher)
        .map_err(|_| unavailable)?;
    if !same_launcher(&mut file, expected).map_err(|_| unavailable)? {
        return Err(unavailable);
    }
    // Hold a handle denying write and delete while this path is used for both
    // the ordinary launch and the helper's subsequent interactive UAC launch.
    let status = Command::new(launcher).arg("--from-app").status();
    drop(file);
    match status.ok().and_then(|status| status.code()) {
        Some(0) => Ok(RouteAuthorization::NextSignIn),
        Some(2) => Err("已取消管理员授权，当前守护继续运行。"),
        Some(3) => Err("本机已有选路登记。更换线路前请先取消原登记。"),
        _ => Err("未能登记登录选路，请用当前 Windows 账号完成授权。"),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Handoff {
    parent: u32,
    nonce: String,
}

fn parse_start(args: &[OsString]) -> io::Result<Option<Handoff>> {
    if !args.iter().any(|arg| arg == ARGUMENT) {
        return Ok(None);
    }
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let [mode, parent, nonce, show] = args else {
        return Err(invalid());
    };
    if mode != ARGUMENT || show != "--show" {
        return Err(invalid());
    }
    let parent = parent
        .to_str()
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|&pid| pid != 0)
        .ok_or_else(invalid)?;
    let nonce = nonce
        .to_str()
        .filter(|value| {
            value.len() == 32
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(invalid)?
        .to_owned();
    Ok(Some(Handoff { parent, nonce }))
}

impl Handoff {
    fn new() -> io::Result<Self> {
        let mut bytes = [0u8; 16];
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(io::Error::other("the operating system RNG failed"));
        }
        let mut nonce = String::with_capacity(32);
        for byte in bytes {
            let _ = write!(&mut nonce, "{byte:02x}");
        }
        Ok(Self {
            parent: unsafe { GetCurrentProcessId() },
            nonce,
        })
    }

    fn ready_event(&self) -> String {
        format!("CampusNetworkGuardian.RouteReady.{}", self.nonce)
    }

    fn commit_event(&self) -> String {
        format!("CampusNetworkGuardian.RouteCommit.{}", self.nonce)
    }
}

struct ComApartment;

impl ComApartment {
    fn initialize() -> io::Result<Self> {
        let result = unsafe {
            CoInitializeEx(
                null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        if result < 0 {
            return Err(io::Error::other(
                "cannot initialize the ShellExecute COM apartment",
            ));
        }
        Ok(Self)
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn launch_elevated(executable: &Path, request: &Handoff, owner: isize) -> io::Result<Handle> {
    let _apartment = ComApartment::initialize()?;
    let executable = wide(executable.as_os_str());
    let parameters = format!("{ARGUMENT} {} {} --show", request.parent, request.nonce);
    let parameters = wide(OsStr::new(&parameters));
    // All arguments above consist of fixed flags, decimal digits and hex digits.
    let mut launch: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    launch.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.hwnd = owner as _;
    launch.lpVerb = w!("runas");
    launch.lpFile = executable.as_ptr();
    launch.lpParameters = parameters.as_ptr();
    launch.nShow = SW_SHOWNORMAL;
    check(unsafe { ShellExecuteExW(&mut launch) })?;
    Handle::new(launch.hProcess)
}

fn wait_first(first: &Handle, second: &Handle, timeout: u32) -> io::Result<bool> {
    let handles = [first.0, second.0];
    match unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout) } {
        WAIT_OBJECT_0 => Ok(true),
        value if value == WAIT_OBJECT_0 + 1 => Ok(false),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("unexpected route handoff wait result")),
    }
}

fn ensure_child_running(child: &Handle) -> io::Result<()> {
    match unsafe { WaitForSingleObject(child.0, 0) } {
        WAIT_TIMEOUT => Ok(()),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

fn request_inner(owner: isize) -> io::Result<()> {
    let executable = std::env::current_exe()?;
    let handoff = Handoff::new()?;
    let ready = current_user_event(&handoff.ready_event())?;
    let commit = current_user_event(&handoff.commit_event())?;
    let child = launch_elevated(&executable, &handoff, owner)?;
    // A terminated child must take precedence even if Ready is also signaled.
    if wait_first(&child, &ready, READY_TIMEOUT_MS)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    ensure_child_running(&child)?;
    check(unsafe { SetEvent(commit.0) })?;
    ensure_child_running(&child)
}

pub(crate) fn request(owner: isize) -> Result<RouteAuthorization, &'static str> {
    let restart = crate::restart::reserve().ok_or("正在安装更新，请稍后重新保存设置。")?;
    match enrollment_exists() {
        Ok(true) => return Ok(RouteAuthorization::NextSignIn),
        Ok(false) => {}
        Err(_) => return Err("无法检查登录选路登记，当前守护继续运行。"),
    }
    if let Some(launcher) = bundled_setup() {
        return enroll_bundled(&launcher);
    }
    request_inner(owner).map_err(|error| {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            "已取消管理员授权，当前守护继续运行。"
        } else if error.kind() == io::ErrorKind::TimedOut {
            "授权接管未及时完成，当前守护继续运行。"
        } else if error.kind() == io::ErrorKind::PermissionDenied {
            "管理员进程未接管。请用当前 Windows 用户完成授权。"
        } else {
            "未能启动管理员进程，当前守护继续运行。"
        }
    })?;
    restart.keep_until_exit();
    Ok(RouteAuthorization::LegacyRestart)
}

fn process_image(process: &Handle) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    check(unsafe {
        QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut length,
        )
    })?;
    Ok(PathBuf::from(OsString::from_wide(
        &buffer[..length as usize],
    )))
}

fn same_image(parent: &Path, current: &Path) -> io::Result<bool> {
    if parent.as_os_str().eq_ignore_ascii_case(current.as_os_str()) {
        return Ok(true);
    }
    // The shell may represent the same executable via a different DOS path.
    let parent = std::fs::canonicalize(parent)?;
    let current = std::fs::canonicalize(current)?;
    Ok(parent.as_os_str().eq_ignore_ascii_case(current.as_os_str()))
}

fn open_event(name: &str, access: u32) -> io::Result<Handle> {
    let name = wide(OsStr::new(&format!("Local\\{name}")));
    Handle::new(unsafe { OpenEventW(access, 0, name.as_ptr()) })
}

pub(crate) fn prepare_start() -> io::Result<bool> {
    let Some(handoff) = parse_start(&std::env::args_os().skip(1).collect::<Vec<_>>())? else {
        return Ok(false);
    };
    if handoff.parent == unsafe { GetCurrentProcessId() } || unsafe { IsUserAnAdmin() } == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let parent = Handle::new(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            handoff.parent,
        )
    })?;
    if !process_has_current_user(parent.0)?
        || !same_image(&process_image(&parent)?, &std::env::current_exe()?)?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let ready = open_event(&handoff.ready_event(), EVENT_MODIFY_STATE)?;
    let commit = open_event(&handoff.commit_event(), SYNCHRONIZATION_SYNCHRONIZE)?;
    check(unsafe { SetEvent(ready.0) })?;
    // Commit takes precedence here. A committed parent may already have exited.
    if !wait_first(&commit, &parent, COMMIT_TIMEOUT_MS)? {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    match unsafe { WaitForSingleObject(parent.0, EXIT_TIMEOUT_MS) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn detects_a_protected_existing_enrollment_without_read_access() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
            ERROR_SHARING_VIOLATION,
        };
        assert!(enrollment_present(Ok(true)).unwrap());
        assert!(!enrollment_present(Ok(false)).unwrap());
        for code in [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND] {
            assert!(!enrollment_present(Err(io::Error::from_raw_os_error(code as i32))).unwrap());
        }
        assert!(enrollment_present(Err(io::Error::from_raw_os_error(
            ERROR_ACCESS_DENIED as i32
        )))
        .unwrap());
        assert!(enrollment_present(Err(io::Error::from_raw_os_error(
            ERROR_SHARING_VIOLATION as i32
        )))
        .is_err());
    }

    #[test]
    fn requires_the_packaged_launcher_bytes_before_starting_setup() {
        use sha2::{Digest, Sha256};
        let original = b"published setup launcher";
        let expected = format!("{:x}", Sha256::digest(original));
        assert!(same_launcher(&mut original.as_slice(), &expected).unwrap());
        assert!(!same_launcher(&mut b"replaced launcher".as_slice(), &expected).unwrap());
    }

    #[test]
    fn elevation_requires_the_exact_private_argument_shape() {
        assert_eq!(
            parse_start(&args(&[ARGUMENT, "3200", NONCE, "--show"])).unwrap(),
            Some(Handoff {
                parent: 3200,
                nonce: NONCE.into(),
            })
        );
        for invalid in [
            vec![ARGUMENT, "3200", NONCE],
            vec![ARGUMENT, "3200", NONCE, "--show", "--from-update"],
            vec!["--show", ARGUMENT, "3200", NONCE],
            vec![ARGUMENT, "0", NONCE, "--show"],
            vec![ARGUMENT, "4294967296", NONCE, "--show"],
            vec![ARGUMENT, "3200", "short", "--show"],
            vec![ARGUMENT, "3200", r"Local\OtherEvent", "--show"],
        ] {
            assert!(parse_start(&args(&invalid)).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn normal_startup_and_update_arguments_do_not_request_a_handoff() {
        assert_eq!(parse_start(&[]).unwrap(), None);
        assert_eq!(parse_start(&args(&["--show"])).unwrap(), None);
        assert_eq!(parse_start(&args(&["--from-update"])).unwrap(), None);
    }

    #[test]
    fn native_process_query_confirms_the_same_user_and_image() {
        let process = Handle::new(unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                GetCurrentProcessId(),
            )
        })
        .unwrap();
        assert!(process_has_current_user(process.0).unwrap());
        assert!(same_image(
            &process_image(&process).unwrap(),
            &std::env::current_exe().unwrap()
        )
        .unwrap());
    }

    #[test]
    fn local_events_are_initially_clear_and_respect_signal_precedence() {
        let handoff = Handoff::new().unwrap();
        let ready = current_user_event(&handoff.ready_event()).unwrap();
        let commit = current_user_event(&handoff.commit_event()).unwrap();
        assert_eq!(
            current_user_event(&handoff.ready_event())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            wait_first(&ready, &commit, 0).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let commit_writer = open_event(&handoff.commit_event(), EVENT_MODIFY_STATE).unwrap();
        check(unsafe { SetEvent(commit_writer.0) }).unwrap();
        assert!(!wait_first(&ready, &commit, 0).unwrap());
        check(unsafe { SetEvent(ready.0) }).unwrap();
        assert!(wait_first(&ready, &commit, 0).unwrap());
        assert!(wait_first(&commit, &ready, 0).unwrap());
    }
}
