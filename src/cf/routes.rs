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
        let timeout = Duration::from_secs(3);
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
        self.tcp + self.jitter + self.failures + self.response.unwrap_or(neutral) / 4
    }
    fn stable(&self) -> bool {
        self.failures == 0 && self.jitter < 25 && self.response.is_some_and(|v| v < 800)
    }
}
struct Plan {
    paths: Vec<Path>,
    width: usize,
    cached: bool,
    delays: HashMap<Path, u64>,
}
impl Planner {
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
    fn plan(&mut self, addresses: Vec<SocketAddr>, exits: &[Route], load: usize) -> Plan {
        self.stats
            .retain(|_, s| s.seen.elapsed() < Duration::from_secs(90));
        let mut paths = Vec::new();
        for addr in addresses {
            if addr.is_ipv4() && cloudflare(addr.ip()) && !exits.is_empty() {
                paths.extend(exits.iter().map(|&route| Path { addr, route }));
            } else {
                paths.push(Path {
                    addr,
                    route: Route::System,
                });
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
                Some((
                    *p,
                    (self.stats.get(p)?.score(neutral).saturating_sub(score) / 2).min(35),
                ))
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

impl Service {
    pub(super) fn race(self: &Arc<Self>, addresses: Vec<SocketAddr>) -> io::Result<Winner> {
        let plan = {
            let mut planner = self.planner.lock().unwrap();
            let exits = planner.exits();
            planner.plan(addresses, &exits, self.pending.load(Ordering::Relaxed))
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
        let plan = p.plan(addresses(), &exits(), 0);
        assert_eq!((plan.paths.len(), plan.width), (8, 4));
        for path in &plan.paths {
            p.sample(*path, Some(70));
        }
        let a = plan.paths[0];
        let b = plan.paths[1];
        p.response(a, Some(Duration::from_millis(300)));
        p.response(b, Some(Duration::from_millis(80)));
        let warm = p.plan(addresses(), &exits(), 0);
        assert!(warm.cached);
        assert_eq!(warm.width, 2);
        assert_eq!(warm.delays[&a], 27);
        assert_eq!(warm.delays[&b], 0);
        p.sample(b, None);
        let retry = p.plan(addresses(), &exits(), 0);
        assert_eq!(retry.width, 6);
        assert_eq!(retry.delays[&b], 35);
        assert_eq!(p.plan(addresses(), &exits(), 64).width, 2);
        for _ in 0..30 {
            p.sample(b, Some(70));
        }
        assert_eq!(p.plan(addresses(), &exits(), 0).delays[&b], 0);
        p.sample(b, Some(400));
        assert!(p.stats[&b].jitter > 50);
        for s in p.stats.values_mut() {
            s.seen -= Duration::from_secs(91);
        }
        let cold = p.plan(addresses(), &exits(), 0);
        assert!(!cold.cached && cold.delays.is_empty());
    }
    #[test]
    fn retain_both_exits_and_best_alternate_ip() {
        let mut p = Planner::default();
        let plan = p.plan(addresses(), &exits(), 0);
        for path in &plan.paths {
            p.sample(*path, Some(if path.route == exits()[0] { 30 } else { 60 }));
        }
        p.response(plan.paths[2], Some(Duration::from_millis(70)));
        let warm = p.plan(addresses(), &exits(), 0);
        assert_eq!(warm.width, 3);
        assert_eq!(warm.paths[1].route, exits()[1]);
        assert_eq!(warm.paths[2], plan.paths[2]);
        assert_eq!(p.plan(addresses(), &[], 0).paths[0].route, Route::System);
        assert_eq!(
            p.plan(vec!["[2606:4700::1]:443".parse().unwrap()], &exits(), 0)
                .paths
                .len(),
            1
        );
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
}
