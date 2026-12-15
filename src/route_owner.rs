use std::{ffi::c_void, io, marker::PhantomData, ptr::null_mut, rc::Rc};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
        },
        EqualSid, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION, PSID,
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::READ_CONTROL,
    System::Threading::{
        CreateMutexExW, ReleaseMutex, WaitForSingleObject, MUTEX_MODIFY_STATE,
        SYNCHRONIZATION_SYNCHRONIZE,
    },
};

const NAME: &str = "Global\\CampusNetworkGuardian.RouteOwner.v1";
const SECURITY_POLICY: &str = "O:BAD:P(A;;0x00120001;;;SY)(A;;0x00120001;;;BA)";

/// Keeps the system-wide IPv4 route writer exclusive for this process.
pub struct RouteOwner {
    handle: MutexHandle,
    // Windows releases a mutex only from the thread that acquired it.
    _thread_bound: PhantomData<Rc<()>>,
}

impl RouteOwner {
    /// Returns `None` when another thread holds the mutex. The owner must keep
    /// the lease until all route writes and cleanup finish.
    pub fn try_acquire() -> io::Result<Option<Self>> {
        Self::acquire_named(NAME, SECURITY_POLICY)
    }

    fn acquire_named(name: &str, policy: &str) -> io::Result<Option<Self>> {
        let expected = SecurityDescriptor::from_sddl(policy)?;
        let handle = MutexHandle::open(name, &expected)?;
        let (_descriptor, owner) = handle.read_owner()?;
        let expected_owner = expected.owner()?;
        // Windows ignores the supplied security descriptor on an existing
        // object. An ordinary user's same-name object must fail closed.
        if unsafe { EqualSid(owner, expected_owner) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected network route mutex owner",
            ));
        }
        match unsafe { WaitForSingleObject(handle.0, 0) } {
            // An abandoned mutex has already granted ownership. RoutePreference
            // reads the active table before the new writer changes anything.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(Self {
                handle,
                _thread_bound: PhantomData,
            })),
            WAIT_TIMEOUT => Ok(None),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other(
                "unexpected network route mutex wait result",
            )),
        }
    }
}

impl Drop for RouteOwner {
    fn drop(&mut self) {
        // Only a granted wait constructs RouteOwner, and it cannot move to
        // another thread. Drop releases before the handle itself closes.
        unsafe { ReleaseMutex(self.handle.0) };
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

struct SecurityDescriptor(LocalMemory);

impl SecurityDescriptor {
    fn from_sddl(policy: &str) -> io::Result<Self> {
        let mut memory = LocalMemory(null_mut());
        let policy = wide(policy);
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                policy.as_ptr(),
                1,
                &mut memory.0,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(memory))
    }

    fn owner(&self) -> io::Result<PSID> {
        let mut owner = null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorOwner(self.0 .0, &mut owner, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if owner.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "network route mutex has no owner",
            ));
        }
        Ok(owner)
    }
}

struct MutexHandle(HANDLE);

impl MutexHandle {
    fn from_raw(raw: HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn open(name: &str, descriptor: &SecurityDescriptor) -> io::Result<Self> {
        let name = wide(name);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0 .0,
            bInheritHandle: 0,
        };
        Self::from_raw(unsafe {
            CreateMutexExW(
                &attributes,
                name.as_ptr(),
                0,
                SYNCHRONIZATION_SYNCHRONIZE | MUTEX_MODIFY_STATE | READ_CONTROL,
            )
        })
    }

    fn read_owner(&self) -> io::Result<(LocalMemory, PSID)> {
        let mut memory = LocalMemory(null_mut());
        let mut owner = null_mut();
        let error = unsafe {
            GetSecurityInfo(
                self.0,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut memory.0,
            )
        };
        if error != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        if owner.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "network route mutex has no owner",
            ));
        }
        Ok((memory, owner))
    }
}

impl Drop for MutexHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        ptr::{null, null_mut},
        sync::atomic::{AtomicU32, Ordering},
        thread,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INVALID_HANDLE, WAIT_OBJECT_0},
        Security::{GetTokenInformation, TokenOwner, TOKEN_OWNER, TOKEN_QUERY},
        System::Threading::{
            CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
        },
    };

    fn isolated_name() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "Global\\CampusNetworkGuardian.RouteOwner.Test.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn policy_for_test() -> String {
        let mut token = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0
        );
        let token = MutexHandle::from_raw(token).unwrap();
        let mut size = 0;
        unsafe { GetTokenInformation(token.0, TokenOwner, null_mut(), 0, &mut size) };
        assert!(size as usize >= std::mem::size_of::<TOKEN_OWNER>());
        let mut storage = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.0,
                    TokenOwner,
                    storage.as_mut_ptr().cast(),
                    size,
                    &mut size,
                )
            },
            0
        );
        let owner = unsafe { (*storage.as_ptr().cast::<TOKEN_OWNER>()).Owner };
        let mut raw_sid = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
                    owner,
                    &mut raw_sid,
                )
            },
            0
        );
        let memory = LocalMemory(raw_sid.cast());
        let length = unsafe { (0..).take_while(|&i| *raw_sid.add(i) != 0).count() };
        let owner =
            unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(raw_sid, length)) };
        drop(memory);
        format!("O:{owner}D:P(A;;0x00120001;;;{owner})")
    }

    #[test]
    fn successive_writers_do_not_overlap() {
        let name = isolated_name();
        let policy = policy_for_test();
        let first = RouteOwner::acquire_named(&name, &policy).unwrap();
        assert!(first.is_some(), "the first writer owns the free mutex");
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    assert!(RouteOwner::acquire_named(&name, &policy).unwrap().is_none());
                })
                .join()
                .unwrap()
        });
        drop(first);
        assert!(RouteOwner::acquire_named(&name, &policy).unwrap().is_some());
    }

    #[test]
    fn a_second_process_cannot_take_the_held_route_lock() {
        const TEST_NAME_ENV: &str = "CNG_ROUTE_OWNER_TEST_MUTEX";
        if let Ok(name) = std::env::var(TEST_NAME_ENV) {
            assert!(name.starts_with("Global\\CampusNetworkGuardian.RouteOwner.Test."));
            assert!(RouteOwner::acquire_named(&name, &policy_for_test())
                .unwrap()
                .is_none());
            return;
        }

        let name = isolated_name();
        let _owner = RouteOwner::acquire_named(&name, &policy_for_test())
            .unwrap()
            .unwrap();
        let checked = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "route_owner::tests::a_second_process_cannot_take_the_held_route_lock",
            ])
            .env(TEST_NAME_ENV, name)
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "child process test failed: {} {}",
            String::from_utf8_lossy(&checked.stdout),
            String::from_utf8_lossy(&checked.stderr)
        );
    }

    #[test]
    fn abandoned_ownership_can_be_acquired_and_released() {
        let name = isolated_name();
        let policy = policy_for_test();
        let descriptor = SecurityDescriptor::from_sddl(&policy).unwrap();
        // Keep the kernel object alive as the owning thread ends without a release.
        let _lifetime = MutexHandle::open(&name, &descriptor).unwrap();
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    let descriptor = SecurityDescriptor::from_sddl(&policy).unwrap();
                    let handle = MutexHandle::open(&name, &descriptor).unwrap();
                    assert_eq!(unsafe { WaitForSingleObject(handle.0, 0) }, WAIT_OBJECT_0);
                    // Closing the thread's handle while another is open does not release ownership.
                })
                .join()
                .unwrap()
        });
        let owner = RouteOwner::acquire_named(&name, &policy).unwrap().unwrap();
        drop(owner);
        thread::scope(|scope| {
            scope
                .spawn(|| assert!(RouteOwner::acquire_named(&name, &policy).unwrap().is_some()))
                .join()
                .unwrap()
        });
    }

    #[test]
    fn rejects_a_different_kernel_object_under_the_same_name() {
        let name = isolated_name();
        let wide_name = wide(&name);
        let event = unsafe { CreateEventW(null(), 0, 0, wide_name.as_ptr()) };
        assert!(!event.is_null());
        let result = RouteOwner::acquire_named(&name, &policy_for_test());
        unsafe { CloseHandle(event) };
        assert_eq!(
            result.err().expect("expected a collision").raw_os_error(),
            Some(ERROR_INVALID_HANDLE as i32)
        );
    }

    #[test]
    fn refuses_a_preexisting_mutex_with_an_unexpected_owner() {
        let name = isolated_name();
        let policy = policy_for_test();
        let descriptor = SecurityDescriptor::from_sddl(&policy).unwrap();
        let _lifetime = MutexHandle::open(&name, &descriptor).unwrap();
        let other_owner = if policy.starts_with("O:S-1-5-18D:") {
            "O:BAD:P(A;;0x00120001;;;BA)"
        } else {
            "O:SYD:P(A;;0x00120001;;;SY)"
        };
        let result = RouteOwner::acquire_named(&name, other_owner);
        assert_eq!(
            result.err().expect("expected an owner mismatch").kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
