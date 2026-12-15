use crate::RoutesConfig;
use campus_network_guardian::{
    network::{self, NetworkConnection, NetworkIdentity},
    portal::{DialState, PortalClient, PortalError, PortalStatus},
    routing::{RoutePreference, RouteTarget},
};
use std::{
    io,
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GetLastError, SetLastError, ERROR_SUCCESS, HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            GetWindowLongPtrW, IsWindow, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
            GWLP_USERDATA, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WM_CLOSE, WM_DESTROY,
            WM_ENDSESSION, WM_POWERBROADCAST, WM_QUERYENDSESSION, WNDCLASSW,
        },
    },
};

const LINK_POLL: Duration = Duration::from_secs(5);
const HEALTHY_POLL: Duration = Duration::from_secs(30);
const RECOVERY_POLL: Duration = Duration::from_secs(15);
const STATUS_LIFETIME: Duration = Duration::from_secs(90);

pub(crate) fn validate(config: &RoutesConfig) -> io::Result<()> {
    let eligible = |identity: &NetworkIdentity| {
        !identity.adapter_id.trim().is_empty()
            && !identity.gateway.is_unspecified()
            && !identity.gateway.is_loopback()
            && !identity.gateway.is_multicast()
            && !identity.gateway.is_broadcast()
    };
    if config.wifi.ssid.as_deref() != Some(b"WHUT-ISP")
        || config.ethernet.ssid.is_some()
        || config
            .wifi
            .adapter_id
            .eq_ignore_ascii_case(&config.ethernet.adapter_id)
        || !eligible(&config.wifi)
        || !eligible(&config.ethernet)
    {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the approved route pair must be WHUT-ISP and a separate Ethernet adapter",
        ))
    } else {
        Ok(())
    }
}

fn usable(status: Option<PortalStatus>) -> bool {
    matches!(
        status,
        Some(PortalStatus::Online(
            DialState::Connected | DialState::Disabled
        ))
    )
}

fn select_routes(
    wifi: Option<RouteTarget>,
    wifi_status: Option<PortalStatus>,
    ethernet: Option<RouteTarget>,
    ethernet_status: Option<PortalStatus>,
) -> Option<(RouteTarget, RouteTarget)> {
    let (wifi, ethernet) = wifi.zip(ethernet)?;
    if wifi.connection.interface_index == ethernet.connection.interface_index {
        return None;
    }
    if usable(wifi_status) {
        Some((wifi, ethernet))
    } else if usable(ethernet_status) {
        Some((ethernet, wifi))
    } else {
        None
    }
}

#[derive(Default)]
struct LinkHealth {
    connection: Option<NetworkConnection>,
    last_status: Option<(Instant, PortalStatus)>,
    next_probe: Option<Instant>,
}

impl LinkHealth {
    fn attach(&mut self, connection: Option<NetworkConnection>) {
        if self.connection != connection {
            *self = Self {
                connection,
                ..Self::default()
            };
        }
    }

    fn status(&self, now: Instant) -> Option<PortalStatus> {
        self.last_status
            .filter(|(at, _)| now.saturating_duration_since(*at) < STATUS_LIFETIME)
            .map(|(_, status)| status)
    }

    fn probe_due(&self, now: Instant) -> Option<NetworkConnection> {
        self.connection
            .filter(|_| self.next_probe.is_none_or(|next| now >= next))
    }

    fn record(&mut self, now: Instant, result: Result<PortalStatus, PortalError>) {
        match result {
            Ok(status) => self.last_status = Some((now, status)),
            Err(PortalError::NetworkChanged) => {
                *self = Self::default();
                return;
            }
            Err(_) => {}
        }
        // A transient transport failure does not erase a recent observation.
        // Explicit offline or dial-failed replies take effect immediately.
        let interval = if usable(result.ok()) {
            HEALTHY_POLL
        } else {
            RECOVERY_POLL
        };
        self.next_probe = Some(now + interval);
    }

    fn target(&mut self, identity: &NetworkIdentity) -> Option<RouteTarget> {
        let current = matched(identity);
        self.attach(current);
        current.map(|connection| RouteTarget {
            connection,
            gateway: identity.gateway,
        })
    }
}

fn matched(identity: &NetworkIdentity) -> Option<NetworkConnection> {
    network::matched_connection(identity).ok().flatten()
}

fn check_status(
    identity: &NetworkIdentity,
    connection: NetworkConnection,
    gate: &Arc<Mutex<()>>,
) -> Result<PortalStatus, PortalError> {
    if matched(identity) != Some(connection) {
        return Err(PortalError::NetworkChanged);
    }
    let expected = identity.clone();
    let portal = PortalClient::new(
        connection.ipv4,
        connection.interface_index,
        move || matched(&expected) == Some(connection),
        Arc::clone(gate),
    );
    let result = portal.status();
    if matched(identity) != Some(connection) {
        return Err(PortalError::NetworkChanged);
    }
    result
}

struct RouteControl {
    preference: Option<RoutePreference>,
    revision: u64,
}

type Shared = Arc<Mutex<RouteControl>>;
type RoutePair = Option<(RouteTarget, RouteTarget)>;

fn lock(shared: &Mutex<RouteControl>) -> MutexGuard<'_, RouteControl> {
    shared.lock().unwrap_or_else(|error| error.into_inner())
}

fn apply(shared: &Shared, revision: u64, pair: RoutePair) {
    let mut control = lock(shared);
    if control.revision == revision {
        if let Some(preference) = &mut control.preference {
            let _ = preference.update(pair);
        }
    }
}

fn poll(config: RoutesConfig, shared: Shared) {
    let gate = Arc::new(Mutex::new(()));
    let mut wifi = LinkHealth::default();
    let mut ethernet = LinkHealth::default();
    let mut last_revision = None;
    loop {
        let revision = {
            let control = lock(&shared);
            if control.preference.is_none() {
                return;
            }
            control.revision
        };
        if last_revision != Some(revision) {
            wifi = LinkHealth::default();
            ethernet = LinkHealth::default();
            last_revision = Some(revision);
        }

        if !crate::selection_is_current(&config) {
            apply(&shared, revision, None);
            wifi = LinkHealth::default();
            ethernet = LinkHealth::default();
            thread::sleep(LINK_POLL);
            continue;
        }

        wifi.attach(matched(&config.wifi));
        ethernet.attach(matched(&config.ethernet));
        // When a physical route disappears, release the old metric before
        // waiting on any portal response. Windows already has the live route.
        if wifi.connection.is_none() || ethernet.connection.is_none() {
            apply(&shared, revision, None);
        }

        let now = Instant::now();
        let wifi_due = wifi.probe_due(now);
        let ethernet_due = ethernet.probe_due(now);
        let sample = |state: &mut LinkHealth,
                      identity: &NetworkIdentity,
                      connection: Option<NetworkConnection>| {
            if let Some(connection) = connection {
                let result = check_status(identity, connection, &gate);
                state.record(Instant::now(), result);
            }
        };
        if wifi_due.is_some() && ethernet_due.is_some() {
            // A timed-out Wi-Fi portal should not delay measuring Ethernet.
            thread::scope(|scope| {
                scope.spawn(|| sample(&mut wifi, &config.wifi, wifi_due));
                sample(&mut ethernet, &config.ethernet, ethernet_due);
            });
        } else {
            sample(&mut wifi, &config.wifi, wifi_due);
            sample(&mut ethernet, &config.ethernet, ethernet_due);
        }

        // Refresh both interface identities immediately before applying the
        // plan. A changed address or adapter invalidates any cached health.
        let wifi_target = wifi.target(&config.wifi);
        let ethernet_target = ethernet.target(&config.ethernet);
        let now = Instant::now();
        let pair = if crate::selection_is_current(&config) {
            select_routes(
                wifi_target,
                wifi.status(now),
                ethernet_target,
                ethernet.status(now),
            )
        } else {
            None
        };
        apply(&shared, revision, pair);
        thread::sleep(LINK_POLL);
    }
}

fn stop(shared: &Mutex<RouteControl>) {
    // Taking the preference prevents the worker from writing again. Portal
    // requests never hold this lock, so logoff cannot wait on the network.
    let preference = lock(shared).preference.take();
    if let Some(mut preference) = preference {
        let _ = preference.update(None);
    }
}

unsafe extern "system" fn proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // Only create_lifecycle_window writes GWLP_USERDATA, and its caller keeps
    // the owning Arc alive until the window has been destroyed.
    let shared =
        unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Mutex<RouteControl>).as_ref() };
    match (message, shared) {
        (WM_QUERYENDSESSION, _) => 1,
        (WM_ENDSESSION, Some(shared)) if w != 0 => {
            stop(shared);
            unsafe { DestroyWindow(hwnd) };
            0
        }
        (WM_CLOSE, Some(shared)) => {
            stop(shared);
            unsafe { DestroyWindow(hwnd) };
            0
        }
        (WM_POWERBROADCAST, Some(shared))
            if matches!(w as u32, PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND) =>
        {
            let mut state = lock(shared);
            state.revision = state.revision.wrapping_add(1);
            1
        }
        (WM_DESTROY, _) => {
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, message, w, l) },
    }
}

fn create_lifecycle_window(shared: &Shared) -> io::Result<HWND> {
    let class = w!("CampusNetworkGuardian.Routes.Lifecycle");
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    let registration = WNDCLASSW {
        lpfnWndProc: Some(proc),
        hInstance: module,
        lpszClassName: class,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { RegisterClassW(&registration) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // A hidden top-level window receives the system logoff messages.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class,
            class,
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err(io::Error::last_os_error());
    }
    // Supply the pointer directly after creation so that the callback never
    // interprets window message parameters as application data.
    unsafe {
        SetLastError(ERROR_SUCCESS);
        if SetWindowLongPtrW(hwnd, GWLP_USERDATA, Arc::as_ptr(shared) as isize) == 0 {
            let error = GetLastError();
            if error != ERROR_SUCCESS {
                DestroyWindow(hwnd);
                return Err(io::Error::from_raw_os_error(error as i32));
            }
        }
    }
    Ok(hwnd)
}

pub(crate) fn run(config: RoutesConfig) -> io::Result<()> {
    validate(&config)?;
    let shared = Arc::new(Mutex::new(RouteControl {
        preference: Some(RoutePreference::default()),
        revision: 0,
    }));
    let hwnd = create_lifecycle_window(&shared)?;
    let worker = Arc::clone(&shared);
    let run = thread::Builder::new()
        .name("campus-route-health".to_owned())
        .spawn(move || poll(config, worker))
        .and_then(|_| {
            let mut message: MSG = unsafe { std::mem::zeroed() };
            loop {
                match unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) } {
                    0 => return Ok(()),
                    -1 => return Err(io::Error::last_os_error()),
                    _ => unsafe {
                        DispatchMessageW(&message);
                    },
                }
            }
        });
    stop(&shared);
    if unsafe { IsWindow(hwnd) } != 0 {
        unsafe { DestroyWindow(hwnd) };
    }
    run
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn identity(adapter_id: &str, ssid: Option<&[u8]>) -> NetworkIdentity {
        NetworkIdentity {
            adapter_id: adapter_id.to_owned(),
            gateway: Ipv4Addr::new(10, 1, 1, 1),
            ssid: ssid.map(<[u8]>::to_vec),
        }
    }

    fn connection(interface_index: u32) -> NetworkConnection {
        NetworkConnection {
            ipv4: Ipv4Addr::new(10, 1, 1, interface_index as u8 + 1),
            interface_index,
        }
    }

    fn target(interface_index: u32) -> RouteTarget {
        RouteTarget {
            connection: connection(interface_index),
            gateway: Ipv4Addr::new(10, 1, 1, 1),
        }
    }

    #[test]
    fn restricts_authorization_to_whut_isp_and_a_distinct_ethernet() {
        let mut config = RoutesConfig {
            wifi: identity("wifi", Some(b"WHUT-ISP")),
            ethernet: identity("ethernet", None),
        };
        assert!(validate(&config).is_ok());
        config.ethernet.adapter_id = "WiFi".to_owned();
        assert!(validate(&config).is_err());
        config.ethernet.adapter_id = "ethernet".to_owned();
        config.ethernet.ssid = Some(b"guest".to_vec());
        assert!(validate(&config).is_err());
        config.ethernet.ssid = None;
        config.wifi.ssid = Some(b"public".to_vec());
        assert!(validate(&config).is_err());
    }

    #[test]
    fn only_confirmed_connectivity_receives_preference() {
        let wifi = Some(target(1));
        let ethernet = Some(target(2));
        let healthy = Some(PortalStatus::Online(DialState::Connected));
        assert_eq!(
            select_routes(wifi, healthy, ethernet, healthy),
            wifi.zip(ethernet)
        );
        assert_eq!(
            select_routes(
                wifi,
                Some(PortalStatus::Online(DialState::Disabled)),
                ethernet,
                healthy,
            ),
            wifi.zip(ethernet)
        );
        for unhealthy in [
            None,
            Some(PortalStatus::Offline),
            Some(PortalStatus::Online(DialState::Pending)),
            Some(PortalStatus::Online(DialState::Failed)),
        ] {
            assert_eq!(
                select_routes(wifi, unhealthy, ethernet, healthy),
                ethernet.zip(wifi)
            );
            assert_eq!(select_routes(wifi, unhealthy, ethernet, unhealthy), None);
        }
        assert_eq!(select_routes(wifi, healthy, None, healthy), None);
        assert_eq!(select_routes(wifi, healthy, wifi, healthy), None);
    }

    #[test]
    fn transient_portal_failure_keeps_health_only_until_expiry() {
        let now = Instant::now();
        let healthy = PortalStatus::Online(DialState::Connected);
        let mut link = LinkHealth::default();
        link.attach(Some(connection(1)));
        link.record(now, Ok(healthy));
        link.record(now + Duration::from_secs(30), Err(PortalError::Network));
        assert_eq!(link.status(now + Duration::from_secs(89)), Some(healthy));
        assert_eq!(link.status(now + Duration::from_secs(90)), None);
    }

    #[test]
    fn updated_identity_and_explicit_network_changes_invalidate_cached_health() {
        let now = Instant::now();
        let healthy = PortalStatus::Online(DialState::Connected);
        let mut link = LinkHealth::default();
        link.attach(Some(connection(1)));
        link.record(now, Ok(healthy));
        assert!(link.probe_due(now).is_none());
        link.attach(Some(connection(2)));
        assert_eq!(link.status(now), None);
        assert_eq!(link.probe_due(now), Some(connection(2)));
        link.record(now, Ok(healthy));
        link.record(now, Err(PortalError::NetworkChanged));
        assert_eq!(link.status(now), None);
        assert!(link.probe_due(now).is_none());
        link.attach(None);
        assert!(link.probe_due(now).is_none());
    }

    #[test]
    fn session_end_clears_the_route_owner_without_waiting_for_network() {
        use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW;

        let shared = Arc::new(Mutex::new(RouteControl {
            preference: Some(RoutePreference::default()),
            revision: 0,
        }));
        // No worker or route is created for this test. These messages are sent
        // only to the test thread's own hidden top-level window.
        let hwnd = create_lifecycle_window(&shared).unwrap();
        unsafe {
            assert_eq!(SendMessageW(hwnd, WM_QUERYENDSESSION, 0, 0), 1);
            SendMessageW(hwnd, WM_ENDSESSION, 0, 0);
        }
        assert!(lock(&shared).preference.is_some());
        unsafe {
            SendMessageW(hwnd, WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as usize, 0);
        }
        assert_eq!(lock(&shared).revision, 1);
        unsafe {
            SendMessageW(hwnd, WM_ENDSESSION, 1, 0);
            assert_eq!(IsWindow(hwnd), 0);
        }
        assert!(lock(&shared).preference.is_none());
    }
}
