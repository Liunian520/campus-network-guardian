use super::*;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub(super) enum Route {
    #[default]
    System,
    Physical {
        index: u32,
        source: Ipv4Addr,
        gateway: Ipv4Addr,
        wifi: bool,
    },
}
impl Route {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "系统线路",
            Self::Physical { wifi: true, .. } => "Wi-Fi",
            Self::Physical { .. } => "以太网",
        }
    }
}

#[cfg(windows)]
fn discover() -> Vec<Route> {
    use campus_network_guardian::{network, routing};
    let mut exits: Vec<_> = network::physical_exits()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(target, wifi)| Some((routing::default_metric(target)?, target, wifi)))
        .collect();
    exits.sort_by_key(|(cost, t, _)| (*cost, t.connection.interface_index));
    let mut seen = [false; 2];
    exits
        .into_iter()
        .filter_map(|(_, t, wifi)| {
            if std::mem::replace(&mut seen[wifi as usize], true) {
                return None;
            }
            Some(Route::Physical {
                index: t.connection.interface_index,
                source: t.connection.ipv4,
                gateway: t.gateway,
                wifi,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Path {
    pub addr: SocketAddr,
    pub route: Route,
}
impl Path {
    fn dial(self) -> io::Result<TcpStream> {
        self.dial_timeout(Duration::from_secs(3))
    }

    fn dial_timeout(self, timeout: Duration) -> io::Result<TcpStream> {
        #[cfg(windows)]
        if let Route::Physical { index, source, .. } = self.route {
            use socket2::{Domain, Protocol, Socket, Type};
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            campus_network_guardian::portal::bind_interface(&socket, index)
                .map_err(|_| io::ErrorKind::AddrNotAvailable)?;
            socket.bind(&SocketAddr::from((source, 0)).into())?;
            socket.connect_timeout(&self.addr.into(), timeout)?;
            let stream: TcpStream = socket.into();
            if stream.local_addr()?.ip() != source {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            return Ok(stream);
        }
        TcpStream::connect_timeout(&self.addr, timeout)
    }
}

#[derive(Default)]
pub(super) struct Planner {
    exits: Option<(Instant, Vec<Route>)>,
    stats: HashMap<Path, Stats>,
}
struct Stats {
    seen: Instant,
    tcp: u64,
    jitter: u64,
    failures: u64,
    response: Option<u64>,
}
impl Stats {
    fn score(&self, neutral: u64) -> u64 {
        self.tcp + self.jitter + self.failures + self.response.unwrap_or(neutral)
    }
    fn stable(&self) -> bool {
        self.failures == 0 && self.jitter < 35 && self.response.is_some_and(|v| v < 600)
    }
}
struct Plan {
    paths: Vec<Path>,
    width: usize,
    cached: bool,
    delays: HashMap<Path, u64>,
}
impl Planner {
    pub(super) fn clear_stats(&mut self) {
        self.stats.clear();
        self.exits = None;
    }
    pub(super) fn best_rtt_for_ip(&self, ip: IpAddr) -> Option<u64> {
        self.stats
            .iter()
            .filter(|(p, s)| p.addr.ip() == ip && s.failures == 0)
            .map(|(_, s)| s.score(0))
            .min()
    }
    pub(super) fn exit_latencies(&self) -> (Option<u64>, Option<u64>) {
        let mut wifi_ms: Option<u64> = None;
        let mut eth_ms: Option<u64> = None;
        for (path, stats) in &self.stats {
            if stats.failures > 0 || stats.seen.elapsed() >= Duration::from_secs(120) {
                continue;
            }
            let Route::Physical { wifi, .. } = path.route else {
                continue;
            };
            let slot = if wifi { &mut wifi_ms } else { &mut eth_ms };
            *slot = Some(slot.map_or(stats.tcp, |prev| prev.min(stats.tcp)));
        }
        (wifi_ms, eth_ms)
    }
    fn exits(&mut self) -> Vec<Route> {
        #[cfg(windows)]
        if self
            .exits
            .as_ref()
            .is_none_or(|(t, _)| t.elapsed() >= Duration::from_secs(5))
        {
            self.exits = Some((Instant::now(), discover()));
        }
        self.exits
            .as_ref()
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
    fn sample(&mut self, path: Path, ms: Option<u64>) {
        if self.stats.len() >= 512 && !self.stats.contains_key(&path) {
            if let Some(key) = self
                .stats
                .iter()
                .min_by_key(|(_, s)| s.seen)
                .map(|(k, _)| *k)
            {
                self.stats.remove(&key);
            }
        }
        let s = self.stats.entry(path).or_insert(Stats {
            seen: Instant::now(),
            tcp: ms.unwrap_or(500),
            jitter: 0,
            failures: 0,
            response: None,
        });
        s.seen = Instant::now();
        if let Some(v) = ms {
            s.jitter = (3 * s.jitter + s.tcp.abs_diff(v)) / 4;
            s.tcp = (3 * s.tcp + v) / 4;
            s.failures /= 2;
        } else {
            s.failures = 500;
        }
    }
    pub fn response(&mut self, path: Path, elapsed: Option<Duration>) {
        if let Some(s) = self.stats.get_mut(&path) {
            let ms = elapsed.map_or(2000, |t| t.as_millis().min(2000) as u64);
            s.response = Some((s.response.unwrap_or(ms) + ms) / 2);
            if elapsed.is_none() {
                s.failures = 500;
            }
        }
    }
    pub fn transfer_feedback(&mut self, path: Path, stalled: bool, slow_ms: Option<u64>) {
        if stalled {
            let s = self.stats.entry(path).or_insert(Stats {
                seen: Instant::now(),
                tcp: 500,
                jitter: 0,
                failures: 600,
                response: Some(2000),
            });
            s.seen = Instant::now();
            s.failures = s.failures.max(600);
            s.response = Some(2000);
        } else if let Some(extra_ms) = slow_ms {
            if let Some(s) = self.stats.get_mut(&path) {
                s.seen = Instant::now();
                let capped = extra_ms.min(2000);
                s.response = Some((s.response.unwrap_or(capped) + capped) / 2);
            }
        }
    }
    fn plan(
        &mut self,
        addresses: Vec<SocketAddr>,
        exits: &[Route],
        load: usize,
        force_physical: bool,
    ) -> Plan {
        self.stats
            .retain(|_, s| s.seen.elapsed() < Duration::from_secs(120));
        let is_physical = |addr: SocketAddr| {
            addr.is_ipv4()
                && !addr.ip().is_loopback()
                && (force_physical || cloudflare(addr.ip()))
                && !exits.is_empty()
        };
        let baseline_physical = addresses.first().is_some_and(|&a| is_physical(a));
        let mut physical_addrs = Vec::new();
        let mut system_paths = Vec::new();
        for addr in addresses {
            if is_physical(addr) {
                physical_addrs.push(addr);
            } else {
                system_paths.push(Path {
                    addr,
                    route: Route::System,
                });
            }
        }
        // Interleave unique IPs across available exits in wave 0 so the first wave tests both
        // distinct servers and distinct NICs, while keeping `(addresses[0], exits[0])` at index 0.
        let mut paths = Vec::new();
        if !baseline_physical {
            paths.extend(system_paths.iter().copied());
        }
        if !physical_addrs.is_empty() {
            for offset in 0..exits.len() {
                for (k, &addr) in physical_addrs.iter().enumerate() {
                    paths.push(Path {
                        addr,
                        route: exits[(k + offset) % exits.len()],
                    });
                }
                if offset == 0 && baseline_physical && !system_paths.is_empty() {
                    paths.extend(system_paths.iter().copied());
                }
            }
        }
        // Keep the first DNS address on the preferred exit as a same-round reference.
        // Unknown paths get a chance to compete without a synthetic latency estimate.
        let neutral = paths
            .iter()
            .filter_map(|p| self.stats.get(p)?.response)
            .min()
            .unwrap_or_default();
        let best = paths
            .iter()
            .filter_map(|p| self.stats.get(p))
            .min_by_key(|s| s.score(neutral));
        let cached = paths
            .iter()
            .any(|p| self.stats.get(p).is_some_and(Stats::stable));
        let score = best.map_or(0, |s| s.score(neutral));
        let degraded = paths.iter().any(|p| {
            self.stats.get(p).is_some_and(|s| {
                s.failures > 0 || s.jitter >= 50 || s.response.is_some_and(|v| v >= 800)
            })
        });
        let mut width = paths.len().min(if load >= 64 {
            2
        } else if force_physical {
            if cached {
                2
            } else {
                3
            }
        } else if degraded {
            6
        } else if cached {
            2
        } else {
            4
        });
        let delays = paths
            .iter()
            .filter_map(|p| {
                let s = self.stats.get(p)?;
                let delay = if s.failures >= 500 {
                    250
                } else {
                    (s.score(neutral).saturating_sub(score) / 2).min(150)
                };
                Some((*p, delay))
            })
            .collect();
        if paths.len() > 1 {
            let first = paths[0];
            paths[1..].sort_by_key(|p| self.stats.get(p).map_or(0, |s| s.score(neutral)));
            if let Some(i) = paths.iter().position(|p| p.route != first.route) {
                // Retain both exits even when stable. Include a better same-exit
                // address alongside the reference if it would otherwise be excluded.
                if i > 1 && width == 2 && load < 64 {
                    width = 3;
                }
                paths[1..=i].rotate_right(1);
            }
        }
        Plan {
            paths,
            width,
            cached,
            delays,
        }
    }
}

pub(super) struct Winner {
    pub stream: TcpStream,
    pub tcp: Duration,
    pub path: Path,
    pub reference: Arc<Baseline>,
    pub cached: bool,
    pub count: usize,
}

pub(super) struct TlsWinner {
    pub stream: TcpStream,
    pub first_bytes: Vec<u8>,
    pub tcp: Duration,
    pub tls: Duration,
    pub handshake: Duration,
    pub path: Path,
    pub reference: Arc<Baseline>,
    pub cached: bool,
    pub count: usize,
    pub pool_alert: bool,
}

pub(super) enum TlsRaceWinner {
    Direct(TlsWinner),
    Upstream {
        stream: TcpStream,
        first_bytes: Vec<u8>,
        handshake: Duration,
    },
}

#[derive(Debug, Default)]
pub(super) struct TlsRaceFailure {
    pub any_tcp: bool,
    pub saw_rst_or_alert: bool,
    pub alert_bytes: Option<Vec<u8>>,
    pub pool_alert: bool,
}

impl Service {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn race_tls(
        self: &Arc<Self>,
        addresses: Vec<SocketAddr>,
        force_physical: bool,
        client_hello: &[u8],
        has_fallback: bool,
        host: &str,
        race_upstream: bool,
        dns_origin_count: usize,
    ) -> Result<TlsRaceWinner, TlsRaceFailure> {
        let pool_ips: Arc<[IpAddr]> = addresses[dns_origin_count.min(addresses.len())..]
            .iter()
            .map(|a| a.ip())
            .collect();
        let plan = {
            let mut planner = self.planner.lock().unwrap();
            let exits = planner.exits();
            planner.plan(
                addresses,
                &exits,
                self.pending.load(Ordering::Relaxed),
                force_physical,
            )
        };
        let Some(&first) = plan.paths.first() else {
            return Err(TlsRaceFailure::default());
        };
        let reference = Arc::new(Baseline::new(first.addr.ip(), first.route));
        let (tx, rx) = mpsc::channel();
        let plan = Arc::new(plan);
        let next = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        let any_tcp = Arc::new(AtomicBool::new(false));
        let saw_rst_or_alert = Arc::new(AtomicBool::new(false));
        let alert_bytes: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let pool_alert = Arc::new(AtomicBool::new(false));
        let client_hello: Arc<[u8]> = Arc::from(client_hello);
        let deadline =
            Instant::now() + Duration::from_millis(if has_fallback { 2200 } else { 6000 });
        let dial_cap = Duration::from_millis(if has_fallback { 1800 } else { 3000 });

        for _ in 0..plan.width {
            if self
                .pending
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 128).then_some(n + 1)
                })
                .is_err()
            {
                break;
            }
            let (tx, svc, reference, plan, next, finished) = (
                tx.clone(),
                self.clone(),
                reference.clone(),
                plan.clone(),
                next.clone(),
                finished.clone(),
            );
            let (client_hello, any_tcp, saw_rst_or_alert, alert_bytes, pool_alert, pool_ips) = (
                client_hello.clone(),
                any_tcp.clone(),
                saw_rst_or_alert.clone(),
                alert_bytes.clone(),
                pool_alert.clone(),
                pool_ips.clone(),
            );
            if thread::Builder::new()
                .spawn(move || {
                    while !finished.load(Ordering::Acquire) && !svc.stop.load(Ordering::Relaxed) {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem <= Duration::from_millis(50) {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&path) = plan.paths.get(i) else {
                            break;
                        };
                        let start = Instant::now();
                        let Ok(mut stream) = path.dial_timeout(rem.min(dial_cap)) else {
                            if i == 0 {
                                let _ = reference.elapsed.set(None);
                            }
                            svc.planner.lock().unwrap().sample(path, None);
                            continue;
                        };
                        let tcp = start.elapsed();
                        any_tcp.store(true, Ordering::Relaxed);
                        svc.planner
                            .lock()
                            .unwrap()
                            .sample(path, Some(tcp.as_millis() as u64));
                        let _ = stream.set_nodelay(true);

                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem <= Duration::from_millis(20) {
                            if i == 0 {
                                let _ = reference.elapsed.set(None);
                            }
                            continue;
                        }
                        let _ = stream.set_write_timeout(Some(rem.min(Duration::from_secs(2))));
                        let tls_start = Instant::now();
                        if stream.write_all(&client_hello).is_err() {
                            saw_rst_or_alert.store(true, Ordering::Relaxed);
                            svc.planner.lock().unwrap().response(path, None);
                            if i == 0 {
                                let _ = reference.elapsed.set(None);
                            }
                            continue;
                        }
                        let rem = deadline.saturating_duration_since(Instant::now());
                        let _ = stream.set_read_timeout(Some(rem.max(Duration::from_millis(50))));
                        let mut buf = [0u8; 8192];
                        let first_resp = stream.read(&mut buf);
                        let tls = tls_start.elapsed();
                        let handshake = start.elapsed();
                        let ok = matches!(first_resp, Ok(n) if n > 0 && buf[0] != 21);
                        svc.planner
                            .lock()
                            .unwrap()
                            .response(path, ok.then_some(tls));
                        if i == 0 {
                            let _ = reference.elapsed.set(ok.then_some(handshake));
                        }
                        if !ok {
                            let is_timeout = matches!(
                                &first_resp,
                                Err(e)
                                    if e.kind() == io::ErrorKind::TimedOut
                                        || e.kind() == io::ErrorKind::WouldBlock
                            );
                            if !is_timeout {
                                saw_rst_or_alert.store(true, Ordering::Relaxed);
                            }
                            if let Ok(n) = first_resp {
                                if n > 0 && buf[0] == 21 {
                                    if pool_ips.contains(&path.addr.ip()) {
                                        pool_alert.store(true, Ordering::Relaxed);
                                    }
                                    let mut guard = alert_bytes.lock().unwrap();
                                    if guard.is_none() {
                                        *guard = Some(buf[..n].to_vec());
                                    }
                                }
                            }
                            continue;
                        }
                        let n = first_resp.unwrap();
                        if plan.width > 1 && !finished.load(Ordering::Acquire) {
                            if let Some(&delay_ms) = plan.delays.get(&path) {
                                if delay_ms > 0 {
                                    let rem_before_deadline = deadline
                                        .saturating_duration_since(Instant::now())
                                        .saturating_sub(Duration::from_millis(50));
                                    let pause =
                                        Duration::from_millis(delay_ms).min(rem_before_deadline);
                                    if !pause.is_zero() {
                                        thread::sleep(pause);
                                    }
                                }
                            }
                        }
                        if !finished.swap(true, Ordering::AcqRel) {
                            let _ = tx.send(TlsRaceWinner::Direct(TlsWinner {
                                stream,
                                first_bytes: buf[..n].to_vec(),
                                tcp,
                                tls,
                                handshake,
                                path,
                                reference,
                                cached: plan.cached,
                                count: next.load(Ordering::Relaxed).min(plan.paths.len()),
                                pool_alert: pool_alert.load(Ordering::Relaxed),
                            }));
                        }
                        break;
                    }
                    svc.pending.fetch_sub(1, Ordering::Relaxed);
                })
                .is_err()
            {
                self.pending.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
        if race_upstream {
            if let Some(upstream) = self.upstream.clone() {
                if self
                    .pending
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        (n < 128).then_some(n + 1)
                    })
                    .is_ok()
                {
                    let (tx, svc, finished, client_hello) = (
                        tx.clone(),
                        self.clone(),
                        finished.clone(),
                        client_hello.clone(),
                    );
                    let host = host.to_owned();
                    if thread::Builder::new()
                        .spawn(move || {
                            let start = Instant::now();
                            thread::sleep(Duration::from_millis(25));
                            if !finished.load(Ordering::Acquire)
                                && !svc.stop.load(Ordering::Relaxed)
                            {
                                let rem = deadline.saturating_duration_since(Instant::now());
                                if rem > Duration::from_millis(50) {
                                    if let Ok(mut stream) =
                                        upstream.connect_timeout(&host, rem.min(dial_cap))
                                    {
                                        let _ = stream.set_nodelay(true);
                                        let rem =
                                            deadline.saturating_duration_since(Instant::now());
                                        if rem > Duration::from_millis(20)
                                            && stream
                                                .set_write_timeout(Some(
                                                    rem.min(Duration::from_secs(2)),
                                                ))
                                                .is_ok()
                                            && stream.write_all(&client_hello).is_ok()
                                        {
                                            let rem =
                                                deadline.saturating_duration_since(Instant::now());
                                            let _ = stream.set_read_timeout(Some(
                                                rem.max(Duration::from_millis(50)),
                                            ));
                                            let mut buf = [0u8; 8192];
                                            if let Ok(n) = stream.read(&mut buf) {
                                                if n > 0
                                                    && buf[0] != 21
                                                    && !finished.swap(true, Ordering::AcqRel)
                                                {
                                                    let _ = tx.send(TlsRaceWinner::Upstream {
                                                        stream,
                                                        first_bytes: buf[..n].to_vec(),
                                                        handshake: start.elapsed(),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            svc.pending.fetch_sub(1, Ordering::Relaxed);
                        })
                        .is_err()
                    {
                        self.pending.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
        }
        drop(tx);
        let result = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        finished.store(true, Ordering::Release);
        result.map_err(|_| TlsRaceFailure {
            any_tcp: any_tcp.load(Ordering::Relaxed),
            saw_rst_or_alert: saw_rst_or_alert.load(Ordering::Relaxed),
            alert_bytes: alert_bytes.lock().unwrap().take(),
            pool_alert: pool_alert.load(Ordering::Relaxed),
        })
    }

    pub(super) fn race(
        self: &Arc<Self>,
        addresses: Vec<SocketAddr>,
        force_physical: bool,
    ) -> io::Result<Winner> {
        let plan = {
            let mut planner = self.planner.lock().unwrap();
            let exits = planner.exits();
            planner.plan(
                addresses,
                &exits,
                self.pending.load(Ordering::Relaxed),
                force_physical,
            )
        };
        let first = *plan.paths.first().ok_or(io::ErrorKind::NotConnected)?;
        let reference = Arc::new(Baseline::new(first.addr.ip(), first.route));
        let (tx, rx) = mpsc::channel();
        let plan = Arc::new(plan);
        let next = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(3);
        for _ in 0..plan.width {
            if self
                .pending
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 128).then_some(n + 1)
                })
                .is_err()
            {
                break;
            }
            let (tx, svc, reference, plan, next, finished) = (
                tx.clone(),
                self.clone(),
                reference.clone(),
                plan.clone(),
                next.clone(),
                finished.clone(),
            );
            if thread::Builder::new()
                .spawn(move || {
                    while !finished.load(Ordering::Acquire)
                        && Instant::now() < deadline
                        && !svc.stop.load(Ordering::Relaxed)
                    {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&path) = plan.paths.get(i) else {
                            break;
                        };
                        let start = Instant::now();
                        let stream = path.dial();
                        let tcp = start.elapsed();
                        if i == 0 {
                            let _ = reference.elapsed.set(stream.is_ok().then_some(tcp));
                        }
                        svc.planner
                            .lock()
                            .unwrap()
                            .sample(path, stream.is_ok().then_some(tcp.as_millis() as u64));
                        if let Ok(stream) = stream {
                            if plan.width > 1 && !finished.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(
                                    *plan.delays.get(&path).unwrap_or(&0),
                                ));
                            }
                            if !finished.swap(true, Ordering::AcqRel) {
                                let _ = tx.send(Winner {
                                    stream,
                                    tcp,
                                    path,
                                    reference,
                                    cached: plan.cached,
                                    count: next.load(Ordering::Relaxed).min(plan.paths.len()),
                                });
                            }
                            break;
                        }
                    }
                    svc.pending.fetch_sub(1, Ordering::Relaxed);
                })
                .is_err()
            {
                self.pending.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
        drop(tx);
        let result = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        finished.store(true, Ordering::Release);
        result.map_err(|_| io::ErrorKind::NotConnected.into())
    }

    pub(super) fn probe_warmup(
        self: &Arc<Self>,
        addresses: Vec<SocketAddr>,
        force_physical: bool,
    ) -> (usize, Option<u64>) {
        let plan = {
            let mut planner = self.planner.lock().unwrap();
            let exits = planner.exits();
            planner.plan(
                addresses,
                &exits,
                self.pending.load(Ordering::Relaxed),
                force_physical,
            )
        };
        let targets: Vec<Path> = plan.paths.into_iter().take(6).collect();
        if targets.is_empty() {
            return (0, None);
        }
        let worker_cap = targets.len().min(3);
        let mut allowed_workers = 0usize;
        for _ in 0..worker_cap {
            if self
                .pending
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 128).then_some(n + 1)
                })
                .is_err()
            {
                break;
            }
            allowed_workers += 1;
        }
        if allowed_workers == 0 {
            return (0, None);
        }
        let next = AtomicUsize::new(0);
        let reachable = AtomicUsize::new(0);
        let best_ms: Mutex<Option<u64>> = Mutex::new(None);
        thread::scope(|scope| {
            for _ in 0..allowed_workers {
                let next = &next;
                let reachable = &reachable;
                let best_ms = &best_ms;
                let targets = &targets;
                scope.spawn(move || {
                    while !self.stop.load(Ordering::Relaxed) {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&path) = targets.get(i) else {
                            break;
                        };
                        let start = Instant::now();
                        let ok = path.dial_timeout(Duration::from_millis(1200)).is_ok();
                        let ms = ok.then_some(start.elapsed().as_millis() as u64);
                        self.planner.lock().unwrap().sample(path, ms);
                        if let Some(rtt) = ms {
                            reachable.fetch_add(1, Ordering::Relaxed);
                            let mut best = best_ms.lock().unwrap();
                            *best = Some(best.map_or(rtt, |prev| prev.min(rtt)));
                        }
                    }
                    self.pending.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        let best = *best_ms.lock().unwrap();
        (reachable.load(Ordering::Relaxed), best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn exits() -> [Route; 2] {
        [true, false].map(|wifi| Route::Physical {
            wifi,
            index: 1 + wifi as u32,
            source: Ipv4Addr::LOCALHOST,
            gateway: Ipv4Addr::LOCALHOST,
        })
    }
    fn addresses() -> Vec<SocketAddr> {
        (1..=4)
            .map(|i| SocketAddr::from(([104, 16, 1, i], 443)))
            .collect()
    }
    #[test]
    fn adaptive_width_and_distinct_routes() {
        let mut p = Planner::default();
        let plan = p.plan(addresses(), &exits(), 0, false);
        assert_eq!((plan.paths.len(), plan.width), (8, 4));
        for path in &plan.paths {
            p.sample(*path, Some(70));
        }
        let a = plan.paths[0];
        let b = plan.paths[1];
        p.response(a, Some(Duration::from_millis(300)));
        p.response(b, Some(Duration::from_millis(80)));
        let warm = p.plan(addresses(), &exits(), 0, false);
        assert!(warm.cached);
        assert_eq!(warm.width, 2);
        assert_eq!(warm.delays[&a], 110);
        assert_eq!(warm.delays[&b], 0);
        p.sample(b, None);
        let retry = p.plan(addresses(), &exits(), 0, false);
        assert_eq!(retry.width, 6);
        assert_eq!(retry.delays[&b], 250);
        assert_eq!(p.plan(addresses(), &exits(), 64, false).width, 2);
        for _ in 0..30 {
            p.sample(b, Some(70));
        }
        assert_eq!(p.plan(addresses(), &exits(), 0, false).delays[&b], 0);
        p.sample(b, Some(400));
        assert!(p.stats[&b].jitter > 50);
        for s in p.stats.values_mut() {
            s.seen -= Duration::from_secs(121);
        }
        let cold = p.plan(addresses(), &exits(), 0, false);
        assert!(!cold.cached && cold.delays.is_empty());

        // GitHub (force_physical = true) stays polite (<=3 cold/degraded, 2 warm) to avoid burst-throttling.
        let mut gp = Planner::default();
        let gh_addrs: Vec<SocketAddr> = (1..=4)
            .map(|i| SocketAddr::from(([20, 27, 163, i], 443)))
            .collect();
        let gh_cold = gp.plan(gh_addrs.clone(), &exits(), 0, true);
        assert_eq!(gh_cold.width, 3);
        for path in &gh_cold.paths {
            gp.sample(*path, Some(60));
        }
        gp.response(gh_cold.paths[0], Some(Duration::from_millis(80)));
        assert_eq!(gp.plan(gh_addrs.clone(), &exits(), 0, true).width, 2);
        gp.sample(gh_cold.paths[1], None);
        assert_eq!(gp.plan(gh_addrs, &exits(), 0, true).width, 3);
    }
    #[test]
    fn retain_both_exits_and_best_alternate_ip() {
        let mut p = Planner::default();
        let plan = p.plan(addresses(), &exits(), 0, false);
        // Cold wave 0 interleaves unique IPs across both exits: (ip0, wifi), (ip1, eth), (ip2, wifi)...
        assert_eq!(plan.paths[0].route, exits()[0]);
        assert_eq!(plan.paths[1].route, exits()[1]);
        assert_ne!(plan.paths[0].addr, plan.paths[1].addr);

        for path in &plan.paths {
            p.sample(*path, Some(if path.route == exits()[0] { 30 } else { 60 }));
        }
        p.response(plan.paths[2], Some(Duration::from_millis(70)));
        let warm = p.plan(addresses(), &exits(), 0, false);
        assert_eq!(warm.width, 3);
        assert_eq!(warm.paths[1].route, exits()[1]);
        assert_eq!(warm.paths[2], plan.paths[2]);

        // Under high load (width=2 -> bumped to 3), both exits plus best alternate remain in wave.
        let loaded = p.plan(addresses(), &exits(), 64, false);
        assert_eq!(loaded.width, 2);
        assert_eq!(loaded.paths[1].route, exits()[1]);

        assert_eq!(
            p.plan(addresses(), &[], 0, false).paths[0].route,
            Route::System
        );
        assert_eq!(
            p.plan(
                vec!["[2606:4700::1]:443".parse().unwrap()],
                &exits(),
                0,
                false
            )
            .paths
            .len(),
            1
        );
        let github_addrs = vec!["20.247.166.64:443".parse().unwrap()];
        assert_eq!(
            p.plan(github_addrs.clone(), &exits(), 0, false).paths.len(),
            1
        );
        assert_eq!(
            p.plan(github_addrs.clone(), &exits(), 0, false).paths[0].route,
            Route::System
        );
        let forced = p.plan(github_addrs, &exits(), 0, true);
        assert_eq!(forced.paths.len(), 2);
        assert_eq!(forced.paths[0].route, exits()[0]);
        assert_eq!(forced.paths[1].route, exits()[1]);
    }
    #[test]
    fn race_tls_skips_stalled_peer_and_picks_healthy_server_hello() {
        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_addr = stalled.local_addr().unwrap();
        let healthy = TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy_addr = healthy.local_addr().unwrap();

        let client_hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
        let server_hello = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00";

        let stalled_worker = thread::spawn(move || {
            let (mut conn, _) = stalled.accept().unwrap();
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            // Blackhole/drop right after receiving ClientHello
            let _ = conn.shutdown(Shutdown::Both);
        });
        let healthy_worker = thread::spawn(move || {
            let (mut conn, _) = healthy.accept().unwrap();
            let mut buf = [0u8; 32];
            let n = conn.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], client_hello);
            conn.write_all(server_hello).unwrap();
            thread::sleep(Duration::from_millis(50));
        });

        let svc = Arc::new(Service::default());
        let TlsRaceWinner::Direct(winner) = svc
            .race_tls(
                vec![stalled_addr, healthy_addr],
                false,
                client_hello,
                true,
                "test.example",
                false,
                2,
            )
            .expect("direct winner")
        else {
            panic!("expected direct winner");
        };
        assert_eq!(winner.path.addr, healthy_addr);
        assert_eq!(winner.first_bytes, server_hello);
        stalled_worker.join().unwrap();
        healthy_worker.join().unwrap();
        let wait_until = Instant::now() + Duration::from_millis(500);
        while winner.reference.elapsed.get().is_none() && Instant::now() < wait_until {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(winner.reference.elapsed.get(), Some(&None));
    }

    #[test]
    fn race_tls_flags_pool_alert_when_pool_candidate_rejects_tls() {
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let pool_node = TcpListener::bind("127.0.0.1:0").unwrap();
        let pool_addr = pool_node.local_addr().unwrap();

        let client_hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
        let server_hello = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00";
        let tls_alert = b"\x15\x03\x03\x00\x02\x02\x28";

        let origin_worker = thread::spawn(move || {
            let (mut conn, _) = origin.accept().unwrap();
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            thread::sleep(Duration::from_millis(40));
            conn.write_all(server_hello).unwrap();
            thread::sleep(Duration::from_millis(50));
        });
        let pool_worker = thread::spawn(move || {
            let (mut conn, _) = pool_node.accept().unwrap();
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            conn.write_all(tls_alert).unwrap();
            thread::sleep(Duration::from_millis(50));
        });

        let svc = Arc::new(Service::default());
        let TlsRaceWinner::Direct(winner) = svc
            .race_tls(
                vec![origin_addr, pool_addr],
                false,
                client_hello,
                true,
                "custom-enterprise.example",
                false,
                1,
            )
            .expect("origin should win")
        else {
            panic!("expected direct winner");
        };
        assert_eq!(winner.path.addr, origin_addr);
        assert_eq!(winner.first_bytes, server_hello);
        assert!(winner.pool_alert);
        origin_worker.join().unwrap();
        pool_worker.join().unwrap();
    }

    #[test]
    fn transfer_feedback_demotes_stalled_and_sluggish_paths() {
        let mut p = Planner::default();
        let addrs = addresses();
        let ex = exits();
        let init = p.plan(addrs.clone(), &ex, 0, false);
        for path in &init.paths {
            p.sample(*path, Some(50));
            p.response(*path, Some(Duration::from_millis(80)));
        }
        let stalled_path = init.paths[1];
        let sluggish_path = init.paths[2];

        p.transfer_feedback(stalled_path, true, None);
        assert!(p.stats[&stalled_path].failures >= 600);

        p.transfer_feedback(sluggish_path, false, Some(1800));
        assert!(p.stats[&sluggish_path].response.unwrap() > 800);

        let next = p.plan(addrs, &ex, 0, false);
        assert_eq!(next.delays[&stalled_path], 250);
        assert!(next.delays[&sluggish_path] > 0);
        // Stalled path is pushed past healthy candidates in sorted tail.
        let pos_stalled = next.paths.iter().position(|&x| x == stalled_path).unwrap();
        let pos_healthy = next
            .paths
            .iter()
            .position(|&x| x != next.paths[0] && x != stalled_path && x != sluggish_path)
            .unwrap();
        assert!(pos_stalled > pos_healthy);
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires two physical Windows exits and public network"]
    fn live_dual_exits() {
        let routes = discover();
        assert_eq!(routes.len(), 2);
        for route in routes {
            let path = Path {
                route,
                addr: "104.16.123.96:443".parse().unwrap(),
            };
            let start = Instant::now();
            let stream = path.dial().unwrap();
            let Route::Physical { source, .. } = route else {
                panic!()
            };
            assert_eq!(stream.local_addr().unwrap().ip(), source);
            eprintln!("{} verified TCP {:?}", route.label(), start.elapsed());
        }
    }

    #[test]
    fn probe_warmup_records_tcp_samples_and_clear_stats_resets_planner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_thread = thread::spawn(move || {
            let _conn = listener.accept().unwrap();
        });

        let svc = Arc::new(Service::default());
        let (reachable, best_ms) = svc.probe_warmup(vec![addr], false);
        assert_eq!(reachable, 1);
        assert!(best_ms.is_some());
        accept_thread.join().unwrap();

        let expected = Path {
            addr,
            route: Route::System,
        };
        {
            let mut planner = svc.planner.lock().unwrap();
            assert!(planner.stats.contains_key(&expected));
            planner.clear_stats();
            assert!(planner.stats.is_empty());
            assert!(planner.exits.is_none());
        }
        assert_eq!(svc.results.lock().unwrap().completed(), 0);
    }

    #[test]
    fn exit_latencies_separates_healthy_wifi_and_ethernet_samples() {
        let mut p = Planner::default();
        let ex = exits();
        let addr1: SocketAddr = "104.16.123.96:443".parse().unwrap();
        let addr2: SocketAddr = "104.16.124.96:443".parse().unwrap();

        let wifi_path = Path {
            addr: addr1,
            route: ex[0],
        };
        let failed_wifi = Path {
            addr: addr2,
            route: ex[0],
        };
        let eth_path = Path {
            addr: addr1,
            route: ex[1],
        };

        p.sample(wifi_path, Some(28));
        p.sample(failed_wifi, Some(10));
        p.sample(failed_wifi, None);
        p.sample(eth_path, Some(16));

        assert_eq!(p.exit_latencies(), (Some(28), Some(16)));
    }
}
