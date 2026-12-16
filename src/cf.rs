use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

mod dns;
mod report;
mod routes;
mod system;
use report::{Attempt, Baseline, Choice, FallbackKind, Outcome, Results, Target};
pub use system::{
    cf_anycast_pool, count, enabled, exit_latencies, poll, race_upstream, refresh, refreshing,
    report, restore, scope, set_cf_anycast_pool, set_race_upstream, set_scope, startup, toggle,
};

// https://www.cloudflare.com/ips-v4 and /ips-v6. Keep PAC and tunnel checks in sync.
const RANGES: &str = "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22
198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13
131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32";

fn ranges() -> impl Iterator<Item = (IpAddr, u32)> {
    RANGES.split_whitespace().map(|s| {
        let (ip, n) = s.split_once('/').unwrap();
        (ip.parse().unwrap(), n.parse().unwrap())
    })
}

const GITHUB_SUFFIXES: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "github.io",
    "ghcr.io",
    "github.global.ssl.fastly.net",
];

fn github_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    GITHUB_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    })
}

fn cloudflare(ip: IpAddr) -> bool {
    ranges().any(|(base, n)| match (ip, base) {
        (IpAddr::V4(x), IpAddr::V4(y)) => (u32::from(x) ^ u32::from(y)).leading_zeros() >= n,
        (IpAddr::V6(x), IpAddr::V6(y)) => (u128::from(x) ^ u128::from(y)).leading_zeros() >= n,
        _ => false,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Upstream {
    addr: SocketAddr,
    bypass: Vec<String>,
}

impl Upstream {
    fn parse(server: &str, exceptions: &str) -> Result<Self, String> {
        let addr = server
            .parse::<SocketAddr>()
            .map_err(|_| "共存模式需要单个本机 HTTP 代理，例如 127.0.0.1:10808。")?;
        if addr.ip() != std::net::Ipv4Addr::LOCALHOST || addr.port() == 0 {
            return Err("仅支持 127.0.0.1 上的本机 HTTP 代理。".into());
        }
        let mut bypass = Vec::new();
        for item in exceptions
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !item.eq_ignore_ascii_case("<local>")
                && !item
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".*-_".contains(&b))
            {
                return Err("存在无法安全转换的代理例外规则，已保留原设置。".into());
            }
            bypass.push(item.to_ascii_lowercase());
        }
        Ok(Self { addr, bypass })
    }

    fn connect_timeout(&self, host: &str, timeout: Duration) -> io::Result<TcpStream> {
        let tcp_timeout = timeout
            .min(Duration::from_secs(2))
            .max(Duration::from_millis(1));
        let io_timeout = timeout.max(Duration::from_millis(1));
        let mut stream = TcpStream::connect_timeout(&self.addr, tcp_timeout)?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout.min(Duration::from_secs(5))))?;
        let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
        stream.write_all(req.as_bytes())?;
        let mut reader = BufReader::new(&mut stream);
        let header = read_header(&mut reader)?;
        if (header.starts_with(b"HTTP/1.1 200 ") || header.starts_with(b"HTTP/1.0 200 "))
            && reader.buffer().is_empty()
        {
            stream.set_read_timeout(None)?;
            stream.set_write_timeout(None)?;
            return Ok(stream);
        }
        Err(io::Error::other("upstream CONNECT rejected"))
    }

    // Establish the entire upstream tunnel before acknowledging CONNECT locally.
    // Never replay application data or forward the browser's proxy headers.
    fn connect(&self, host: &str) -> io::Result<TcpStream> {
        self.connect_timeout(host, Duration::from_secs(10))
    }
}

fn read_header(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut header = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut used = 0;
        for b in chunk {
            header.push(*b);
            used += 1;
            if header.len() > 16384 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        reader.consume(used);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(header)
}

fn pac(port: u16, upstream: Option<&Upstream>, cf_on: bool, github_on: bool) -> String {
    let checks = ranges()
        .filter_map(|(ip, n)| match ip {
            IpAddr::V4(ip) => Some(format!(
                "isInNet(ip,'{ip}','{}')",
                std::net::Ipv4Addr::from(u32::MAX << (32 - n))
            )),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" || ");
    let mut bypass = String::new();
    let default = if let Some(proxy) = upstream {
        for rule in &proxy.bypass {
            if rule == "<local>" {
                bypass.push_str("if (isPlainHostName(host)) return 'DIRECT';\n");
            } else {
                bypass.push_str(&format!(
                    "if (shExpMatch(host,'{rule}')) return 'DIRECT';\n"
                ));
            }
        }
        format!("PROXY {}", proxy.addr)
    } else {
        "DIRECT".into()
    };
    let github_rule = if github_on {
        let escaped = GITHUB_SUFFIXES
            .iter()
            .map(|s| s.replace('.', "\\."))
            .collect::<Vec<_>>()
            .join("|");
        format!(
            " if (/^(.*\\.)?({escaped})$/i.test(host)) return \"PROXY 127.0.0.1:{port}; {default}\";\n"
        )
    } else {
        String::new()
    };
    let cf_rule = if cf_on {
        format!(
            " var ip=dnsResolve(host);\n if (ip && (isInNet(ip,'198.18.0.0','255.254.0.0') || {checks})) return \"PROXY 127.0.0.1:{port}; {default}\";\n"
        )
    } else {
        String::new()
    };
    format!(
        r#"function FindProxyForURL(url, host) {{
 host=host.toLowerCase();
 if (host=="localhost" || host=="::1" || host=="[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host)) return "DIRECT";
 {bypass}
 var standard="{default}";
 if (!/^(https|wss):\/\//i.test(url) || isPlainHostName(host) || /^[0-9.]+$/.test(host) || /\.local$/i.test(host)) return standard;
 var authority=url.split('/')[2];
 if (authority.indexOf(':')>=0 && !/:443$/.test(authority)) return standard;
 if (host=="cloudflare-dns.com" || host=="dns.alidns.com" || /\.(localhost|lan|internal|home|corp|localdomain|intranet|private|test|invalid|example|arpa|onion)$/i.test(host)) return standard;
{github_rule}{cf_rule} return standard;
}}"#
    )
}

const BLOCKED_RST_TTL: Duration = Duration::from_secs(600);
const BLOCKED_TIMEOUT_TTL: Duration = Duration::from_secs(120);

fn is_tls_client_hello(data: &[u8]) -> bool {
    data.len() >= 6 && data[0] == 22 && data[1] == 3 && data[5] == 1
}

struct Service {
    url: String,
    upstream: Option<Upstream>,
    cf_on: bool,
    github_on: bool,
    dns: dns::Cache,
    direct_blocked: Mutex<HashMap<String, Instant>>,
    pool_excluded: Mutex<HashMap<String, Instant>>,
    fake: AtomicUsize,
    unresolved: AtomicUsize,
    planner: Mutex<routes::Planner>,
    results: Mutex<Results>,
    wake: std::sync::OnceLock<SocketAddr>,
    stop: AtomicBool,
    stop_signal: (Mutex<bool>, Condvar),
    refreshing: AtomicBool,
    last_refresh: Mutex<Option<(Instant, String)>>,
    active: AtomicUsize,
    pending: AtomicUsize,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            url: String::new(),
            upstream: None,
            cf_on: true,
            github_on: true,
            dns: dns::Cache::default(),
            direct_blocked: Mutex::default(),
            pool_excluded: Mutex::default(),
            fake: AtomicUsize::new(0),
            unresolved: AtomicUsize::new(0),
            planner: Mutex::default(),
            results: Mutex::default(),
            wake: std::sync::OnceLock::new(),
            stop: AtomicBool::new(false),
            stop_signal: (Mutex::new(false), Condvar::new()),
            refreshing: AtomicBool::new(false),
            last_refresh: Mutex::default(),
            active: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
        }
    }
}

const POOL_EXCLUDED_TTL: Duration = Duration::from_secs(1800);

const CF_ANYCAST_POOL: &[[u8; 4]] = &[
    [104, 16, 132, 229],
    [104, 17, 175, 85],
    [104, 18, 26, 120],
    [172, 64, 155, 209],
    [162, 159, 135, 42],
    [188, 114, 97, 7],
];

fn cf_anycast_pool_addrs() -> Vec<SocketAddr> {
    CF_ANYCAST_POOL
        .iter()
        .map(|octets| SocketAddr::from((*octets, 443)))
        .collect()
}

fn is_pool_ineligible_host(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    [
        "cloudflare.com",
        "cloudflareclient.com",
        "cloudflareaccess.com",
        "one.one.one.one",
    ]
    .iter()
    .any(|suffix| {
        h.eq_ignore_ascii_case(suffix)
            || (h.len() > suffix.len()
                && h[h.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.')
    })
}

fn is_host_cached(map: &Mutex<HashMap<String, Instant>>, host: &str) -> bool {
    let now = Instant::now();
    let mut cache = map.lock().unwrap();
    cache.retain(|_, exp| *exp > now);
    cache.contains_key(host)
}

fn mark_host_cached(map: &Mutex<HashMap<String, Instant>>, host: &str, ttl: Duration) {
    let now = Instant::now();
    let mut cache = map.lock().unwrap();
    cache.retain(|_, exp| *exp > now);
    if cache.len() >= 512 && !cache.contains_key(host) {
        if let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
    }
    cache.insert(host.to_owned(), now + ttl);
}

fn warmup_targets(cf_on: bool, github_on: bool) -> Vec<(&'static str, bool)> {
    let mut targets = Vec::new();
    if cf_on {
        targets.push(("www.cloudflare.com", false));
    }
    if github_on {
        targets.push(("github.com", true));
        targets.push(("raw.githubusercontent.com", true));
    }
    targets
}

fn format_refresh_summary(cf_best: Option<u64>, gh_best: Option<u64>, reachable: usize) -> String {
    match (cf_best, gh_best) {
        (Some(cf), Some(gh)) => {
            format!("已完成测速：CF {cf} ms · GH {gh} ms（{reachable} 条可用）")
        }
        (Some(cf), None) => format!("已完成测速：CF {cf} ms（{reachable} 条可用）"),
        (None, Some(gh)) => format!("已完成测速：GH {gh} ms（{reachable} 条可用）"),
        (None, None) => "测速完成：暂未发现可用直连路径，将按需走原线路".into(),
    }
}

impl Service {
    fn wait_for_stop_or_timeout(&self, wait: Duration) -> bool {
        let (lock, cv) = &self.stop_signal;
        let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + wait;
        while !*stopped && !self.stop.load(Ordering::Relaxed) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (guard, timeout_res) = cv
                .wait_timeout(stopped, rem)
                .unwrap_or_else(|e| e.into_inner());
            stopped = guard;
            if timeout_res.timed_out() {
                break;
            }
        }
        *stopped || self.stop.load(Ordering::Relaxed)
    }

    fn warmup_once(self: &Arc<Self>) -> (Option<u64>, Option<u64>, usize) {
        let mut cf_best: Option<u64> = None;
        let mut gh_best: Option<u64> = None;
        let mut total_reachable = 0usize;
        for (host, is_github) in warmup_targets(self.cf_on, self.github_on) {
            if self.stop.load(Ordering::Relaxed) {
                break;
            }
            let addrs = if is_github {
                self.dns.resolve_github(host)
            } else {
                self.dns.resolve(host)
            };
            let Some(addrs) = addrs.filter(|a| !a.is_empty()) else {
                continue;
            };
            let (reachable, best) = self.probe_warmup(addrs, is_github);
            total_reachable += reachable;
            if let Some(ms) = best {
                let slot = if is_github {
                    &mut gh_best
                } else {
                    &mut cf_best
                };
                *slot = Some(slot.map_or(ms, |prev| prev.min(ms)));
            }
        }
        if self.cf_on && system::cf_anycast_pool() && !self.stop.load(Ordering::Relaxed) {
            let (reachable, best) = self.probe_warmup(cf_anycast_pool_addrs(), false);
            total_reachable += reachable;
            if let Some(ms) = best {
                cf_best = Some(cf_best.map_or(ms, |prev| prev.min(ms)));
            }
        }
        (cf_best, gh_best, total_reachable)
    }

    pub(super) fn run_manual_refresh(self: &Arc<Self>) {
        self.dns.clear();
        self.direct_blocked.lock().unwrap().clear();
        self.pool_excluded.lock().unwrap().clear();
        self.planner.lock().unwrap().clear_stats();
        let (cf_best, gh_best, reachable) = self.warmup_once();
        if !self.stop.load(Ordering::Relaxed) {
            *self.last_refresh.lock().unwrap() = Some((
                Instant::now(),
                format_refresh_summary(cf_best, gh_best, reachable),
            ));
        }
        self.refreshing.store(false, Ordering::Release);
    }
    fn is_direct_blocked(&self, host: &str) -> bool {
        is_host_cached(&self.direct_blocked, host)
    }

    fn mark_direct_blocked(&self, host: &str, ttl: Duration) {
        mark_host_cached(&self.direct_blocked, host, ttl);
    }

    fn is_pool_excluded(&self, host: &str) -> bool {
        is_host_cached(&self.pool_excluded, host)
    }

    fn mark_pool_excluded(&self, host: &str, ttl: Duration) {
        mark_host_cached(&self.pool_excluded, host, ttl);
    }

    fn augment_cf_addresses(
        &self,
        host: &str,
        mut dns_addrs: Vec<SocketAddr>,
        pool_enabled: bool,
    ) -> (Vec<SocketAddr>, usize) {
        let dns_len = dns_addrs.len();
        if !pool_enabled
            || dns_addrs.is_empty()
            || is_pool_ineligible_host(host)
            || self.is_pool_excluded(host)
            || !dns_addrs.iter().all(|a| cloudflare(a.ip()))
        {
            return (dns_addrs, dns_len);
        }
        let mut pool = cf_anycast_pool_addrs();
        {
            let planner = self.planner.lock().unwrap();
            pool.sort_by_key(|addr| planner.best_rtt_for_ip(addr.ip()).unwrap_or(u64::MAX));
        }
        let mut added = 0usize;
        for addr in pool {
            if dns_addrs.len() >= 6 || added >= 4 {
                break;
            }
            if !dns_addrs.contains(&addr) {
                dns_addrs.push(addr);
                added += 1;
            }
        }
        (dns_addrs, dns_len)
    }

    fn connect_fallback(&self, host: &str, synthetic: Option<SocketAddr>) -> io::Result<TcpStream> {
        if let Some(proxy) = &self.upstream {
            proxy.connect(host)
        } else if let Some(addr) = synthetic {
            TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        } else {
            Err(io::ErrorKind::NotConnected.into())
        }
    }

    fn serve(self: &Arc<Self>, mut client: TcpStream, path: &str, script: &str) -> io::Result<()> {
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut reader = BufReader::new(&mut client);
        let header = read_header(&mut reader)?;
        let buffered = reader.buffer().to_vec();
        let request = String::from_utf8_lossy(&header);
        let line = request.lines().next().unwrap_or_default();
        if line.starts_with(&format!("GET {path} HTTP/1.")) {
            return write!(client,"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{script}",script.len());
        }
        let Some(host) = target(line) else {
            return client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        };
        let host = host.to_ascii_lowercase();
        if self.upstream.is_some() && self.is_direct_blocked(&host) {
            let mut remote = self.connect_fallback(&host, None)?;
            if self.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            client.set_read_timeout(None)?;
            client.set_write_timeout(None)?;
            client.set_nodelay(true)?;
            remote.set_nodelay(true)?;
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            remote.write_all(&buffered)?;
            return relay(client, remote);
        }

        let github = self.github_on && github_host(&host);
        let mut addresses = Vec::new();
        let mut synthetic = None;
        let mut os_first = None;

        if github && self.upstream.is_some() {
            if let Some(ips) = self.dns.resolve_github(&host).filter(|ips| !ips.is_empty()) {
                addresses = ips;
            } else {
                for addr in (host.as_str(), 443).to_socket_addrs().into_iter().flatten() {
                    if os_first.is_none() {
                        os_first = Some(addr);
                    }
                    if dns::fake(addr.ip()) {
                        synthetic = Some(addr);
                    }
                    if dns::public_ip(addr.ip())
                        && addresses.len() < 4
                        && !addresses.contains(&addr)
                    {
                        addresses.push(addr);
                    }
                }
                if addresses.is_empty() {
                    self.unresolved.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else if !github && self.cf_on && self.upstream.is_some() {
            if let Some(cached) = self.dns.peek_cached(false, &host) {
                if let Some(ips) = cached {
                    addresses = ips;
                }
            } else {
                let mut cf_os = Vec::new();
                for addr in (host.as_str(), 443).to_socket_addrs().into_iter().flatten() {
                    if os_first.is_none() {
                        os_first = Some(addr);
                    }
                    if dns::fake(addr.ip()) {
                        synthetic = Some(addr);
                    }
                    if cloudflare(addr.ip()) && cf_os.len() < 4 && !cf_os.contains(&addr) {
                        cf_os.push(addr);
                    }
                }
                addresses = cf_os;
                if synthetic.is_some() {
                    self.fake.fetch_add(1, Ordering::Relaxed);
                    if addresses.is_empty() {
                        match self.dns.resolve(&host) {
                            Some(ips) => {
                                addresses = ips;
                            }
                            None => {
                                self.unresolved.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        } else {
            let mut cf_os = Vec::new();
            let mut gh_os = Vec::new();
            for addr in (host.as_str(), 443).to_socket_addrs().into_iter().flatten() {
                if os_first.is_none() {
                    os_first = Some(addr);
                }
                if dns::fake(addr.ip()) {
                    synthetic = Some(addr);
                }
                if cloudflare(addr.ip()) && cf_os.len() < 4 && !cf_os.contains(&addr) {
                    cf_os.push(addr);
                }
                if dns::public_ip(addr.ip()) && gh_os.len() < 4 && !gh_os.contains(&addr) {
                    gh_os.push(addr);
                }
            }
            let blocked_bypass = synthetic.is_some() && self.is_direct_blocked(&host);
            if !blocked_bypass {
                if github {
                    if synthetic.is_some() {
                        self.fake.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some(ips) = self.dns.resolve_github(&host).filter(|ips| !ips.is_empty())
                    {
                        addresses = ips;
                    } else if !gh_os.is_empty() {
                        addresses = gh_os;
                    } else {
                        self.unresolved.fetch_add(1, Ordering::Relaxed);
                    }
                } else if self.cf_on {
                    addresses = cf_os;
                    if synthetic.is_some() {
                        self.fake.fetch_add(1, Ordering::Relaxed);
                        if addresses.is_empty() {
                            match self.dns.resolve(&host) {
                                Some(ips) => {
                                    addresses = ips;
                                }
                                None => {
                                    self.unresolved.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        }

        let target_kind = if github {
            Target::GitHub
        } else {
            Target::Cloudflare
        };
        let dns_addrs = if !github && self.cf_on && !addresses.is_empty() {
            addresses.clone()
        } else {
            Vec::new()
        };
        let (addresses, dns_origin_count) = if !github && self.cf_on && !addresses.is_empty() {
            self.augment_cf_addresses(&host, addresses, system::cf_anycast_pool())
        } else {
            let len = addresses.len();
            (addresses, len)
        };
        let has_fallback = self.upstream.is_some() || synthetic.is_some();
        let candidates = addresses.len();
        if candidates == 0 {
            let mut remote = if has_fallback {
                self.connect_fallback(&host, synthetic)
            } else if let Some(addr) = os_first {
                TcpStream::connect_timeout(&addr, Duration::from_secs(4))
            } else {
                Err(io::ErrorKind::NotConnected.into())
            }?;
            if self.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            client.set_read_timeout(None)?;
            client.set_write_timeout(None)?;
            client.set_nodelay(true)?;
            remote.set_nodelay(true)?;
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            remote.write_all(&buffered)?;
            return relay(client, remote);
        }

        let mut attempt = Some(Attempt::new(&self.results));
        if self.stop.load(Ordering::Relaxed) {
            if let Some(a) = attempt.take() {
                a.cancel();
            }
            return Ok(());
        }
        client.set_write_timeout(None)?;
        client.set_nodelay(true)?;
        if let Err(e) = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n") {
            if let Some(a) = attempt.take() {
                a.cancel();
            }
            return Err(e);
        }
        let Some(payload) = read_initial_payload(&mut client, &buffered)? else {
            if let Some(a) = attempt.take() {
                a.cancel();
            }
            return Ok(());
        };

        if is_tls_client_hello(&payload) {
            let used_anycast_pool = !github && addresses.len() > dns_origin_count;
            match self.race_tls(
                addresses,
                github,
                &payload,
                has_fallback,
                &host,
                system::race_upstream(),
                dns_origin_count,
            ) {
                Ok(routes::TlsRaceWinner::Direct(winner)) => {
                    let chosen_path = winner.path;
                    if winner.pool_alert {
                        self.mark_pool_excluded(&host, POOL_EXCLUDED_TTL);
                    }
                    let used_pool_ip = !github && !dns_addrs.contains(&chosen_path.addr);
                    if let Some(a) = attempt.take() {
                        a.finish(Outcome::Selected(Choice {
                            target: target_kind,
                            ip: winner.path.addr.ip(),
                            candidates: winner.count,
                            route: winner.path.route,
                            cached: winner.cached,
                            tcp: winner.tcp,
                            handshake: winner.handshake,
                            reference: winner.reference,
                            first: winner.tls,
                            observed: Instant::now(),
                        }));
                    }
                    winner.stream.set_read_timeout(None)?;
                    winner.stream.set_write_timeout(None)?;
                    client.write_all(&winner.first_bytes)?;
                    return relay_bidirectional_monitored(
                        client,
                        winner.stream,
                        |stalled, slow_ms| {
                            if stalled && used_pool_ip {
                                self.mark_pool_excluded(&host, POOL_EXCLUDED_TTL);
                            }
                            self.planner.lock().unwrap().transfer_feedback(
                                chosen_path,
                                stalled,
                                slow_ms,
                            );
                        },
                    );
                }
                Ok(routes::TlsRaceWinner::Upstream {
                    stream,
                    first_bytes,
                    handshake,
                }) => {
                    if let Some(a) = attempt.take() {
                        a.finish(Outcome::Fallback(FallbackKind::UpstreamFaster(handshake)));
                    }
                    stream.set_read_timeout(None)?;
                    stream.set_write_timeout(None)?;
                    client.write_all(&first_bytes)?;
                    return relay_bidirectional(client, stream);
                }
                Err(fail) => {
                    if !github && (used_anycast_pool || fail.pool_alert) {
                        self.mark_pool_excluded(&host, POOL_EXCLUDED_TTL);
                    }
                    if has_fallback {
                        let kind = if fail.any_tcp {
                            let ttl = if fail.saw_rst_or_alert {
                                BLOCKED_RST_TTL
                            } else {
                                BLOCKED_TIMEOUT_TTL
                            };
                            self.mark_direct_blocked(&host, ttl);
                            FallbackKind::TlsBlocked
                        } else {
                            FallbackKind::Connect
                        };
                        let mut fallback = self.connect_fallback(&host, synthetic)?;
                        fallback.set_nodelay(true)?;
                        fallback.write_all(&payload)?;
                        if let Some(a) = attempt.take() {
                            a.finish(Outcome::Fallback(kind));
                        }
                        return relay_bidirectional(client, fallback);
                    }
                    if let Some(alert) = fail.alert_bytes {
                        let _ = client.write_all(&alert);
                    }
                    let _ = client.shutdown(Shutdown::Both);
                    return Err(io::ErrorKind::NotConnected.into());
                }
            }
        }

        // Non-TLS CONNECT traffic on port 443 falls back to TCP-level racing.
        let selected = self.race(addresses, github).ok();
        let (mut remote, measurement) = if let Some(routes::Winner {
            stream,
            tcp,
            path,
            reference,
            cached,
            count,
        }) = selected
        {
            (stream, Some((tcp, path, reference, cached, count)))
        } else if has_fallback {
            (self.connect_fallback(&host, synthetic)?, None)
        } else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        remote.set_nodelay(true)?;
        let Some((tcp, path, reference, cached, count)) = measurement else {
            if let Some(a) = attempt.take() {
                a.finish(Outcome::Fallback(FallbackKind::Connect));
            }
            remote.write_all(&payload)?;
            return relay(client, remote);
        };
        let ip = remote.peer_addr()?.ip();
        let started = Instant::now();
        let first_timeout = if has_fallback {
            Duration::from_millis(2200)
        } else {
            Duration::from_secs(6)
        };
        let mut buf = [0u8; 8192];
        let write_ok = remote.write_all(&payload).is_ok();
        let first_resp = if write_ok {
            let _ = remote.set_read_timeout(Some(first_timeout));
            remote.read(&mut buf)
        } else {
            Err(io::ErrorKind::ConnectionReset.into())
        };
        let elapsed = started.elapsed();
        let ok = matches!(first_resp, Ok(n) if n > 0 && buf[0] != 21);
        self.planner
            .lock()
            .unwrap()
            .response(path, ok.then_some(elapsed));

        if ok {
            let n = first_resp.unwrap();
            if let Some(a) = attempt.take() {
                a.finish(Outcome::Selected(Choice {
                    target: target_kind,
                    ip,
                    candidates: count,
                    route: path.route,
                    cached,
                    tcp,
                    handshake: tcp + elapsed,
                    reference,
                    first: elapsed,
                    observed: Instant::now(),
                }));
            }
            remote.set_read_timeout(None)?;
            client.write_all(&buf[..n])?;
            return relay_bidirectional(client, remote);
        }

        if let Ok(n) = first_resp {
            if n > 0 {
                remote.set_read_timeout(None)?;
                client.write_all(&buf[..n])?;
                return relay_bidirectional(client, remote);
            }
        }
        let _ = client.shutdown(Shutdown::Both);
        let _ = remote.shutdown(Shutdown::Both);
        first_resp.map(|_| ())
    }

    fn close(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut stopped) = self.stop_signal.0.lock() {
            *stopped = true;
            self.stop_signal.1.notify_all();
        }
        if let Some(addr) = self.wake.get() {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(100));
        }
    }

    fn listen(self: &Arc<Self>, listener: TcpListener, path: String) -> io::Result<()> {
        let _ = self.wake.set(listener.local_addr()?);
        let script = Arc::new(pac(
            listener.local_addr()?.port(),
            self.upstream.as_ref(),
            self.cf_on,
            self.github_on,
        ));
        let path = Arc::new(path);
        let svc = self.clone();
        thread::Builder::new().spawn(move || {
            while !svc.stop.load(Ordering::Relaxed) {
                let Ok((client, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                };
                if svc.stop.load(Ordering::Acquire) {
                    break;
                }
                if svc.active.load(Ordering::Relaxed) >= 96 {
                    continue;
                }
                svc.active.fetch_add(1, Ordering::Relaxed);
                let (worker, path, script) = (svc.clone(), path.clone(), script.clone());
                if thread::Builder::new()
                    .spawn(move || {
                        let _ = worker.serve(client, &path, &script);
                        worker.active.fetch_sub(1, Ordering::Relaxed);
                    })
                    .is_err()
                {
                    svc.active.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })?;
        let warmup_svc = self.clone();
        let _ = thread::Builder::new()
            .name("cf-warmup".into())
            .spawn(move || {
                if warmup_svc.wait_for_stop_or_timeout(Duration::from_secs(3)) {
                    return;
                }
                loop {
                    if !warmup_svc.refreshing.load(Ordering::Relaxed) {
                        let _ = warmup_svc.warmup_once();
                    }
                    if warmup_svc.wait_for_stop_or_timeout(Duration::from_secs(300)) {
                        break;
                    }
                }
            });
        Ok(())
    }
}

fn read_initial_payload(client: &mut TcpStream, buffered: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut data = if buffered.is_empty() {
        let mut first = [0u8; 8192];
        client.set_read_timeout(Some(Duration::from_secs(15)))?;
        let n = match client.read(&mut first) {
            Ok(0) | Err(_) => return Ok(None),
            Ok(n) => n,
        };
        first[..n].to_vec()
    } else {
        buffered.to_vec()
    };
    if is_tls_client_hello(&data) {
        let rec_len = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        if rec_len <= 8192 && data.len() < rec_len {
            let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
            while data.len() < rec_len {
                let mut extra = [0u8; 4096];
                let need = (rec_len - data.len()).min(extra.len());
                match client.read(&mut extra[..need]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&extra[..n]),
                }
            }
        }
    }
    client.set_read_timeout(None)?;
    Ok(Some(data))
}

fn target(line: &str) -> Option<&str> {
    let host = line
        .strip_prefix("CONNECT ")?
        .split_once(" HTTP/1.")?
        .0
        .strip_suffix(":443")?;
    (host.len() <= 253
        && host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(host)
}

fn relay_bidirectional(mut client: TcpStream, mut remote: TcpStream) -> io::Result<()> {
    let mut input = client.try_clone()?;
    let mut output = remote.try_clone()?;
    let upload = thread::Builder::new().spawn(move || {
        let result = io::copy(&mut input, &mut output);
        let _ = output.shutdown(Shutdown::Write);
        result
    })?;
    let result = io::copy(&mut remote, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = remote.shutdown(Shutdown::Both);
    upload.join().map_err(|_| io::Error::other("relay"))??;
    result.map(|_| ())
}

fn relay_bidirectional_monitored(
    mut client: TcpStream,
    mut remote: TcpStream,
    on_finish: impl FnOnce(bool, Option<u64>),
) -> io::Result<()> {
    let mut input = client.try_clone()?;
    let mut output = remote.try_clone()?;
    let started = Instant::now();
    let pending_since_ms = Arc::new(AtomicU64::new(0));
    let first_write_ms = Arc::new(AtomicU64::new(0));
    let last_down_ms = Arc::new(AtomicU64::new(0));
    let remote_eof = Arc::new(AtomicBool::new(false));
    let client_stalled = Arc::new(AtomicBool::new(false));

    let u_pending = Arc::clone(&pending_since_ms);
    let u_first = Arc::clone(&first_write_ms);
    let u_last_down = Arc::clone(&last_down_ms);
    let u_remote_eof = Arc::clone(&remote_eof);
    let u_client_stalled = Arc::clone(&client_stalled);

    let upload = thread::Builder::new().spawn(move || -> io::Result<u64> {
        let mut buf = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            match input.read(&mut buf) {
                Ok(0) => {
                    let now_ms = started.elapsed().as_millis().max(1) as u64;
                    let pending = u_pending.load(Ordering::Acquire);
                    if !u_remote_eof.load(Ordering::Acquire)
                        && pending > 0
                        && now_ms.saturating_sub(pending) >= 1500
                    {
                        u_client_stalled.store(true, Ordering::Release);
                    }
                    let _ = output.shutdown(Shutdown::Write);
                    return Ok(total);
                }
                Ok(n) => {
                    output.write_all(&buf[..n])?;
                    total += n as u64;
                    let now_ms = started.elapsed().as_millis().max(1) as u64;
                    let _ =
                        u_first.compare_exchange(0, now_ms, Ordering::AcqRel, Ordering::Acquire);
                    let _ =
                        u_pending.compare_exchange(0, now_ms, Ordering::AcqRel, Ordering::Acquire);
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let now_ms = started.elapsed().as_millis().max(1) as u64;
                    if !u_remote_eof.load(Ordering::Acquire) {
                        let pending = u_pending.load(Ordering::Acquire);
                        let last_down = u_last_down.load(Ordering::Acquire);
                        if (pending > 0 && now_ms.saturating_sub(pending) >= 1500)
                            || (last_down > 0 && now_ms.saturating_sub(last_down) >= 2000)
                        {
                            u_client_stalled.store(true, Ordering::Release);
                        }
                    }
                    let _ = output.shutdown(Shutdown::Both);
                    return Err(e);
                }
            }
        }
    })?;

    let mut buf = [0u8; 16 * 1024];
    let mut down_bytes = 0u64;
    let mut max_wait_ms = 0u64;
    let mut burst_32k_ms = None;
    let mut remote_err_stall = false;
    let result: io::Result<()> = loop {
        match remote.read(&mut buf) {
            Ok(0) => {
                remote_eof.store(true, Ordering::Release);
                break Ok(());
            }
            Ok(n) => {
                let now_ms = started.elapsed().as_millis().max(1) as u64;
                last_down_ms.store(now_ms, Ordering::Release);
                let prev = pending_since_ms.swap(0, Ordering::AcqRel);
                if prev > 0 {
                    max_wait_ms = max_wait_ms.max(now_ms.saturating_sub(prev));
                }
                down_bytes += n as u64;
                if burst_32k_ms.is_none() && down_bytes >= 32 * 1024 {
                    let fw = first_write_ms.load(Ordering::Acquire);
                    if fw > 0 {
                        burst_32k_ms = Some(now_ms.saturating_sub(fw));
                    }
                }
                if let Err(e) = client.write_all(&buf[..n]) {
                    break Err(e);
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if !remote_eof.load(Ordering::Acquire)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    )
                {
                    remote_err_stall = true;
                }
                break Err(e);
            }
        }
    };

    let _ = client.shutdown(Shutdown::Both);
    let _ = remote.shutdown(Shutdown::Both);
    let up_result = upload.join().map_err(|_| io::Error::other("relay"))?;
    let stalled = remote_err_stall || client_stalled.load(Ordering::Acquire);
    let slow = [
        Some(max_wait_ms).filter(|&v| v >= 1200),
        burst_32k_ms.filter(|&v| v >= 1200),
    ]
    .into_iter()
    .flatten()
    .max();
    on_finish(stalled, slow);
    up_result?;
    result
}

fn relay(client: TcpStream, remote: TcpStream) -> io::Result<()> {
    relay_observed(client, remote, |_| {})
}
fn relay_observed(
    mut client: TcpStream,
    mut remote: TcpStream,
    observe: impl FnOnce(bool),
) -> io::Result<()> {
    let mut input = client.try_clone()?;
    let mut output = remote.try_clone()?;
    let upload = thread::Builder::new().spawn(move || {
        let result = io::copy(&mut input, &mut output);
        let _ = output.shutdown(Shutdown::Write);
        result
    })?;
    let mut buf = [0u8; 8192];
    let first = remote.read(&mut buf);
    // An immediate TLS Alert (record type 21) is not a usable response.
    // Forward every record unchanged, including alerts.
    observe(matches!(first,Ok(n) if n>0 && buf[0]!=21));
    let result = first.and_then(|n| {
        if n == 0 {
            return Ok(0);
        }
        remote.set_read_timeout(None)?;
        client.write_all(&buf[..n])?;
        io::copy(&mut remote, &mut client)
    });
    let _ = client.shutdown(Shutdown::Both);
    let _ = remote.shutdown(Shutdown::Both);
    upload.join().map_err(|_| io::Error::other("relay"))??;
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn prefix_boundaries() {
        for ip in [
            "104.16.0.0",
            "104.27.255.255",
            "2606:4700::1",
            "2a06:98c7::1",
        ] {
            assert!(cloudflare(ip.parse().unwrap()));
        }
        for ip in [
            "104.15.255.255",
            "104.28.0.0",
            "127.0.0.1",
            "::1",
            "2a06:98c8::1",
        ] {
            assert!(!cloudflare(ip.parse().unwrap()));
        }
    }
    #[test]
    fn only_https_domain_tunnels() {
        assert_eq!(
            target("CONNECT example.com:443 HTTP/1.1"),
            Some("example.com")
        );
        for line in [
            "CONNECT 127.0.0.1:443 HTTP/1.1",
            "CONNECT example.com:80 HTTP/1.1",
            "GET / HTTP/1.1",
            "CONNECT a@b.com:443 HTTP/1.1",
        ] {
            assert!(target(line).is_none());
        }
    }
    fn start() -> (Arc<Service>, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let svc = Arc::new(Service::default());
        svc.listen(listener, "/test.pac".into()).unwrap();
        (svc, addr)
    }
    #[test]
    fn local_pac_and_rejection() {
        let (svc, addr) = start();
        for (request, expected) in [
            ("GET /test.pac", format!("PROXY {addr}; DIRECT")),
            ("CONNECT localhost:443", "403 Forbidden".into()),
        ] {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            write!(stream, "{request} HTTP/1.1\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.contains(&expected));
        }
        svc.close();
    }
    #[test]
    fn immediate_tls_alert_is_relayed_but_not_counted_as_success() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut server = listener.accept().unwrap().0;
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let local = listener.accept().unwrap().0;
        let record = [21, 3, 3, 0, 2, 2, 40];
        server.write_all(&record).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut received = None;
        relay_observed(local, remote, |ok| received = Some(ok)).unwrap();
        assert_eq!(received, Some(false));
        let mut data = [0; 7];
        client.read_exact(&mut data).unwrap();
        assert_eq!(data, record);
    }
    #[test]
    fn race_and_relay() {
        let svc = Arc::new(Service::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let outgoing = svc
            .race(vec![listener.local_addr().unwrap()], false)
            .unwrap()
            .stream;
        let peer = listener.accept().unwrap().0;
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let input = listener.accept().unwrap().0;
        let worker = thread::spawn(move || relay(input, outgoing));
        for (mut sender, mut recipient) in [(&client, &peer), (&peer, &client)] {
            recipient
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            sender.write_all(b"test").unwrap();
            let mut data = [0; 4];
            recipient.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"test");
        }
        peer.shutdown(Shutdown::Write).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        worker.join().unwrap().unwrap();
    }
    #[test]
    #[ignore = "requires public network access"]
    fn live_pac() {
        check_pac(None);
        check_pac(Some(
            Upstream::parse("127.0.0.1:10808", "<local>;192.168.*;*.internal").unwrap(),
        ));
    }
    fn check_pac(upstream: Option<Upstream>) {
        use std::ptr::null;
        use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinHttp::*};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = upstream.as_ref().map(|u| u.addr.to_string());
        let svc = Arc::new(Service {
            upstream,
            ..Service::default()
        });
        svc.listen(listener, "/test.pac".into()).unwrap();
        let script: Vec<_> = format!("http://{addr}/test.pac")
            .encode_utf16()
            .chain([0])
            .collect();
        unsafe {
            let session = WinHttpOpen(null(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
            assert!(!session.is_null());
            for (url, expected) in [
                (
                    "https://www.cloudflare.com/",
                    Some(
                        proxy
                            .as_ref()
                            .map_or_else(|| addr.to_string(), |p| format!("{addr};{p}")),
                    ),
                ),
                ("http://example.com/", proxy.clone()),
                ("https://cloudflare-dns.com/", proxy.clone()),
                ("https://dns.alidns.com/", proxy.clone()),
                (
                    "https://github.com/",
                    Some(
                        proxy
                            .as_ref()
                            .map_or_else(|| addr.to_string(), |p| format!("{addr};{p}")),
                    ),
                ),
                ("https://private.lan/", proxy.clone()),
                ("https://example.com:8443/", proxy.clone()),
                ("https://192.168.0.1/", None),
                ("https://printer/", None),
            ] {
                let url: Vec<_> = url.encode_utf16().chain([0]).collect();
                let mut options: WINHTTP_AUTOPROXY_OPTIONS = std::mem::zeroed();
                options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
                options.lpszAutoConfigUrl = script.as_ptr();
                let mut info: WINHTTP_PROXY_INFO = std::mem::zeroed();
                assert_ne!(
                    WinHttpGetProxyForUrl(session, url.as_ptr(), &mut options, &mut info),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
                let actual = if info.lpszProxy.is_null() {
                    None
                } else {
                    let mut len = 0;
                    while *info.lpszProxy.add(len) != 0 {
                        len += 1;
                    }
                    Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                        info.lpszProxy,
                        len,
                    )))
                };
                GlobalFree(info.lpszProxy.cast());
                GlobalFree(info.lpszProxyBypass.cast());
                assert_eq!(actual, expected);
            }
            WinHttpCloseHandle(session);
        }
        svc.close();
    }
    #[test]
    #[ignore = "requires public network access"]
    fn live_https() {
        let (svc, addr) = start();
        let mut ok = true;
        for _ in 0..3 {
            ok &= fetch_https(addr);
            let results = svc.results.lock().unwrap();
            eprintln!(
                "FakeIP {} {:?}",
                svc.fake.load(Ordering::Relaxed),
                results.display(svc.unresolved.load(Ordering::Relaxed), true, true)
            );
        }
        svc.close();
        let results = svc.results.lock().unwrap();
        assert!(ok);
        assert_eq!(results.success, 3);
        assert!(!results.display(0, true, true)[1].is_empty());
    }

    #[test]
    #[ignore = "requires an active Windows loopback HTTP proxy and public network access"]
    fn live_fallback() {
        let proxy = system::manual_proxy_for_test().expect("local proxy");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let svc = Arc::new(Service {
            upstream: Some(proxy),
            ..Service::default()
        });
        // Isolate the failed-dial path from availability of the public DNS service.
        svc.dns.cached("www.cloudflare.com", |_| {
            Some((vec!["104.16.123.96:443".parse().unwrap()], 60))
        });
        // Exhaust direct dial slots deterministically, without changing Windows settings.
        svc.pending.store(128, Ordering::Relaxed);
        svc.listen(listener, "/test.pac".into()).unwrap();
        assert!(fetch_https(addr));
        svc.close();
        assert_eq!(svc.results.lock().unwrap().success, 0);
        assert_eq!(svc.results.lock().unwrap().completed(), 1);
        assert_eq!(svc.results.lock().unwrap().fallback, 1);
    }

    fn fetch_https(addr: SocketAddr) -> bool {
        let status = std::process::Command::new("curl.exe")
            .args([
                "--proxy",
                &format!("http://{addr}"),
                "--max-time",
                "12",
                "-sS",
                "-o",
                "NUL",
                "https://www.cloudflare.com/cdn-cgi/trace",
            ])
            .status()
            .unwrap();
        status.success()
    }

    #[test]
    fn validate_upstream_and_exceptions() {
        for addr in [
            "10.0.0.1:123",
            "127.0.0.1:0",
            "socks=127.0.0.1:10808",
            "127.0.0.1:80;host:89",
        ] {
            assert!(Upstream::parse(addr, "").is_err());
        }
        assert!(Upstream::parse("127.0.0.1:8080", "');bad").is_err());
        let proxy = Upstream::parse("127.0.0.1:8080", "<local>;10.*;*.Example.COM").unwrap();
        let script = pac(5555, Some(&proxy), true, true);
        assert!(script.contains("127.0.0.1:5555; PROXY 127.0.0.1:8080"));
        assert!(script.contains("*.example.com"));
        assert!(!script.contains("; DIRECT"));
    }

    #[test]
    fn github_host_matching() {
        for host in [
            "github.com",
            "API.GITHUB.COM.",
            "raw.githubusercontent.com",
            "github.githubassets.com",
            "docs.github.io",
            "ghcr.io",
            "github.global.ssl.fastly.net",
        ] {
            assert!(github_host(host), "{host}");
        }
        for host in [
            "evilgithub.com",
            "notgithubusercontent.com",
            "example.com",
            "cloudflare-dns.com",
            "dns.alidns.com",
        ] {
            assert!(!github_host(host), "{host}");
        }
    }

    #[test]
    fn pac_respects_scope_switches_and_bypasses_doh() {
        let both = pac(5555, None, true, true);
        assert!(both.contains("dns.alidns.com"));
        assert!(both.contains("cloudflare-dns.com"));
        assert!(both.contains("github\\.com"));
        assert!(both.contains("dnsResolve(host)"));

        let cf_only = pac(5555, None, true, false);
        assert!(!cf_only.contains("github\\.com"));
        assert!(cf_only.contains("dnsResolve(host)"));

        let gh_only = pac(5555, None, false, true);
        assert!(gh_only.contains("github\\.com"));
        assert!(!gh_only.contains("dnsResolve(host)"));
    }

    #[test]
    fn fallback_preserves_domain_and_rejects_auth_challenge() {
        for success in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let upstream = Upstream {
                addr: listener.local_addr().unwrap(),
                bypass: vec![],
            };
            let worker = thread::spawn(move || {
                let (mut client, _) = listener.accept().unwrap();
                let header = read_header(&mut BufReader::new(&mut client)).unwrap();
                assert_eq!(
                    header,
                    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"
                );
                if success {
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .unwrap();
                } else {
                    client
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .unwrap();
                }
            });
            assert_eq!(upstream.connect("example.org").is_ok(), success);
            worker.join().unwrap();
        }
    }

    #[test]
    fn tls_client_hello_detection() {
        let hello = [22u8, 3, 1, 0, 5, 1, 0, 0, 1, 0];
        assert!(is_tls_client_hello(&hello));
        assert!(!is_tls_client_hello(b"GET / HTTP/1.1\r\n"));
        assert!(!is_tls_client_hello(&[21, 3, 3, 0, 2, 2, 40]));
        assert!(!is_tls_client_hello(&[22, 3, 1]));
    }

    #[test]
    fn direct_tls_rst_falls_back_to_upstream_and_caches_blocked_host() {
        let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();
        let direct_worker = thread::spawn(move || {
            let (mut conn, _) = direct_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf);
            // Simulate SNI reset/EOF right after receiving ClientHello
            let _ = conn.shutdown(Shutdown::Both);
        });

        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let client_hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
        let server_hello = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00";
        let upstream_worker = thread::spawn(move || {
            let (mut conn, _) = upstream_listener.accept().unwrap();
            let mut reader = BufReader::new(&mut conn);
            let hdr = read_header(&mut reader).unwrap();
            assert!(String::from_utf8_lossy(&hdr).starts_with("CONNECT blocked.github.com:443"));
            let mut left = reader.buffer().to_vec();
            drop(reader);
            conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            while left.len() < client_hello.len() {
                let mut tmp = [0u8; 64];
                let n = conn.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                left.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(&left[..client_hello.len()], client_hello);
            conn.write_all(server_hello).unwrap();
            let _ = conn.shutdown(Shutdown::Both);
        });

        let svc = Arc::new(Service {
            upstream: Some(Upstream {
                addr: upstream_addr,
                bypass: vec![],
            }),
            ..Service::default()
        });
        svc.dns.cached_with(true, "blocked.github.com", |_| {
            Some((vec![direct_addr], 60))
        });

        // Simulate FakeIP / blocked host lookup via service listen + manual CONNECT?
        // Notice `direct_addr` is 127.0.0.1, which `public_ip` filters, so let's seed `resolve_github`?
        // Wait: `serve` calls `to_socket_addrs` which ignores non-public IPs unless `dns.resolve_github` runs!
        // `to_socket_addrs` on "blocked.github.com" might fail in offline tests; instead invoke `serve`
        // directly when `dns` isn't reached? Wait: `serve` only calls `dns.resolve_github` if `github` is true,
        // AND `blocked.github.com` IS a github_host! Wait: `to_socket_addrs` fails/returns empty, then
        // `self.dns.resolve_github("blocked.github.com")` returns our seeded `Some(vec![direct_addr])`!
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let svc_run = svc.clone();
        let proxy_worker = thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            let _ = svc_run.serve(client, "/test.pac", "");
        });

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(
                b"CONNECT blocked.github.com:443 HTTP/1.1\r\nHost: blocked.github.com:443\r\n\r\n",
            )
            .unwrap();
        let mut resp_reader = BufReader::new(&mut client);
        let connect_hdr = read_header(&mut resp_reader).unwrap();
        assert!(String::from_utf8_lossy(&connect_hdr).contains("200 Connection Established"));
        let mut trailing = resp_reader.buffer().to_vec();
        drop(resp_reader);
        client.write_all(client_hello).unwrap();
        while trailing.len() < server_hello.len() {
            let mut tmp = [0u8; 64];
            let n = client.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            trailing.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(trailing, server_hello);
        let _ = client.shutdown(Shutdown::Both);

        proxy_worker.join().unwrap();
        direct_worker.join().unwrap();
        upstream_worker.join().unwrap();

        let results = svc.results.lock().unwrap();
        assert_eq!(results.fallback, 1);
        assert_eq!(results.completed(), 1);
        assert!(svc.is_direct_blocked("blocked.github.com"));
    }

    #[test]
    fn idle_client_close_does_not_count_as_failure() {
        let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        direct_listener.set_nonblocking(true).unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();

        let svc = Arc::new(Service::default());
        svc.dns
            .cached_with(true, "idle.github.com", |_| Some((vec![direct_addr], 60)));

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let svc_run = svc.clone();
        let proxy_worker = thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            let _ = svc_run.serve(client, "/test.pac", "");
        });

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .write_all(b"CONNECT idle.github.com:443 HTTP/1.1\r\nHost: idle.github.com:443\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(&mut client);
        let hdr = read_header(&mut reader).unwrap();
        assert!(String::from_utf8_lossy(&hdr).contains("200 Connection Established"));
        drop(reader);
        let _ = client.shutdown(Shutdown::Both);
        drop(client);

        proxy_worker.join().unwrap();
        assert!(matches!(
            direct_listener.accept(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        ));

        let results = svc.results.lock().unwrap();
        assert_eq!(results.completed(), 0);
        assert_eq!(results.pending, 0);
    }

    #[test]
    fn tls_race_skips_blackholed_ip_and_selects_healthy_peer() {
        let blackholed = TcpListener::bind("127.0.0.1:0").unwrap();
        let blackholed_addr = blackholed.local_addr().unwrap();
        let blackholed_worker = thread::spawn(move || {
            let (mut conn, _) = blackholed.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf);
            let _ = conn.shutdown(Shutdown::Both);
        });

        let client_hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
        let server_hello = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00";
        let healthy = TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy_addr = healthy.local_addr().unwrap();
        let healthy_worker = thread::spawn(move || {
            let (mut conn, _) = healthy.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], client_hello);
            conn.write_all(server_hello).unwrap();
            let mut ping = [0u8; 4];
            conn.read_exact(&mut ping).unwrap();
            assert_eq!(&ping, b"ping");
            conn.write_all(b"pong").unwrap();
            let _ = conn.shutdown(Shutdown::Both);
        });

        let unused_upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let svc = Arc::new(Service {
            upstream: Some(Upstream {
                addr: unused_upstream.local_addr().unwrap(),
                bypass: vec![],
            }),
            ..Service::default()
        });
        svc.dns.cached_with(true, "race.github.com", |_| {
            Some((vec![blackholed_addr, healthy_addr], 60))
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let svc_run = svc.clone();
        let proxy_worker = thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            svc_run.serve(client, "/test.pac", "").unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"CONNECT race.github.com:443 HTTP/1.1\r\nHost: race.github.com:443\r\n\r\n")
            .unwrap();
        let mut resp_reader = BufReader::new(&mut client);
        let connect_hdr = read_header(&mut resp_reader).unwrap();
        assert!(String::from_utf8_lossy(&connect_hdr).contains("200 Connection Established"));
        let mut trailing = resp_reader.buffer().to_vec();
        drop(resp_reader);

        client.write_all(client_hello).unwrap();
        while trailing.len() < server_hello.len() {
            let mut tmp = [0u8; 64];
            let n = client.read(&mut tmp).unwrap();
            assert!(n > 0);
            trailing.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(trailing, server_hello);
        client.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
        let _ = client.shutdown(Shutdown::Both);

        proxy_worker.join().unwrap();
        blackholed_worker.join().unwrap();
        healthy_worker.join().unwrap();

        let results = svc.results.lock().unwrap();
        assert_eq!(results.success, 1);
        assert_eq!(results.gh_success, 1);
        assert_eq!(results.fallback, 0);
        assert_eq!(results.completed(), 1);
        assert!(!svc.is_direct_blocked("race.github.com"));
    }

    #[test]
    fn monitored_relay_reports_clean_vs_reset_transfers() {
        // 1. Clean fast transfer reports stalled=false, slow=None
        let remote_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote_conn = TcpStream::connect(remote_listener.local_addr().unwrap()).unwrap();
        let mut server = remote_listener.accept().unwrap().0;

        let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client_app = TcpStream::connect(local_listener.local_addr().unwrap()).unwrap();
        let local_proxy = local_listener.accept().unwrap().0;

        let relay_worker = thread::spawn(move || {
            let mut got = None;
            let res = relay_bidirectional_monitored(local_proxy, remote_conn, |stalled, slow| {
                got = Some((stalled, slow));
            });
            (res, got)
        });

        client_app.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut req_buf = [0u8; 32];
        let n = server.read(&mut req_buf).unwrap();
        assert_eq!(&req_buf[..n], b"GET / HTTP/1.1\r\n\r\n");
        server.write_all(b"HTTP/1.1 200 OK\r\n\r\nok").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        client_app.shutdown(Shutdown::Write).unwrap();
        let mut body = Vec::new();
        client_app.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"HTTP/1.1 200 OK\r\n\r\nok");

        let (res, got) = relay_worker.join().unwrap();
        res.unwrap();
        assert_eq!(got, Some((false, None)));

        // 2. Abrupt TCP RST from remote mid-transfer reports stalled=true
        let rst_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rst_conn = TcpStream::connect(rst_listener.local_addr().unwrap()).unwrap();
        let mut rst_server = rst_listener.accept().unwrap().0;

        let app_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut rst_client = TcpStream::connect(app_listener.local_addr().unwrap()).unwrap();
        let rst_proxy = app_listener.accept().unwrap().0;

        let rst_worker = thread::spawn(move || {
            let mut got = None;
            let _ = relay_bidirectional_monitored(rst_proxy, rst_conn, |stalled, slow| {
                got = Some((stalled, slow));
            });
            got
        });

        rst_client.write_all(b"GET /stall").unwrap();
        let mut req = [0u8; 16];
        let _ = rst_server.read(&mut req);
        rst_server.write_all(b"partial").unwrap();
        // Force TCP RST on drop via SO_LINGER=0
        let _ = socket2::SockRef::from(&rst_server).set_linger(Some(Duration::ZERO));
        drop(rst_server);

        let mut partial = [0u8; 16];
        let _ = rst_client.read(&mut partial);
        let _ = rst_client.shutdown(Shutdown::Both);

        let rst_report = rst_worker.join().unwrap();
        assert_eq!(rst_report.map(|(stalled, _)| stalled), Some(true));
    }

    #[test]
    fn race_tls_upstream_wins_when_direct_is_slow_and_respects_direct_first_mode() {
        let client_hello = [22u8, 3, 1, 0, 5, 1, 0, 0, 1, 0];
        let direct_reply = [22u8, 3, 3, 0, 4, b'D', b'I', b'R', b'!'];
        let proxy_reply = [22u8, 3, 3, 0, 4, b'P', b'R', b'X', b'!'];

        let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();
        let direct_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = direct_listener.accept().unwrap();
                let mut buf = [0u8; 32];
                let _ = conn.read(&mut buf);
                thread::sleep(Duration::from_millis(280));
                let _ = conn.write_all(&direct_reply);
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_thread = thread::spawn(move || {
            let (conn, _) = proxy_listener.accept().unwrap();
            let mut reader = BufReader::new(conn);
            let header = read_header(&mut reader).unwrap();
            let req_str = std::str::from_utf8(&header).unwrap();
            assert!(req_str.starts_with("CONNECT slow.example:443 HTTP/1.1\r\n"));
            let mut conn = reader.into_inner();
            conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            let mut hello = [0u8; 10];
            conn.read_exact(&mut hello).unwrap();
            assert_eq!(hello, client_hello);
            conn.write_all(&proxy_reply).unwrap();
            thread::sleep(Duration::from_millis(50));
        });

        let svc = Arc::new(Service {
            upstream: Some(Upstream {
                addr: proxy_addr,
                bypass: Vec::new(),
            }),
            ..Service::default()
        });

        // 1. Speed-first mode (race_upstream = true): fast upstream beats slow direct
        match svc
            .race_tls(
                vec![direct_addr],
                false,
                &client_hello,
                true,
                "slow.example",
                true,
                1,
            )
            .ok()
        {
            Some(routes::TlsRaceWinner::Upstream { first_bytes, .. }) => {
                assert_eq!(first_bytes, proxy_reply);
            }
            Some(routes::TlsRaceWinner::Direct(_)) => {
                panic!("expected upstream to win over slow direct responder")
            }
            None => panic!("expected upstream race win"),
        }

        // 2. Direct-first mode (race_upstream = false): waits for direct, never uses upstream
        match svc
            .race_tls(
                vec![direct_addr],
                false,
                &client_hello,
                true,
                "slow.example",
                false,
                1,
            )
            .ok()
        {
            Some(routes::TlsRaceWinner::Direct(winner)) => {
                assert_eq!(winner.first_bytes, direct_reply);
            }
            Some(routes::TlsRaceWinner::Upstream { .. }) => {
                panic!("direct-first mode must not race upstream")
            }
            None => panic!("expected direct win"),
        }

        direct_thread.join().unwrap();
        proxy_thread.join().unwrap();
    }

    #[test]
    fn warmup_targets_and_summary_cover_all_scopes() {
        assert_eq!(
            warmup_targets(true, true),
            vec![
                ("www.cloudflare.com", false),
                ("github.com", true),
                ("raw.githubusercontent.com", true),
            ]
        );
        assert_eq!(
            warmup_targets(true, false),
            vec![("www.cloudflare.com", false)]
        );
        assert_eq!(
            warmup_targets(false, true),
            vec![("github.com", true), ("raw.githubusercontent.com", true)]
        );
        assert!(warmup_targets(false, false).is_empty());

        assert_eq!(
            format_refresh_summary(Some(28), Some(46), 6),
            "已完成测速：CF 28 ms · GH 46 ms（6 条可用）"
        );
        assert_eq!(
            format_refresh_summary(Some(24), None, 3),
            "已完成测速：CF 24 ms（3 条可用）"
        );
        assert_eq!(
            format_refresh_summary(None, Some(52), 2),
            "已完成测速：GH 52 ms（2 条可用）"
        );
        assert_eq!(
            format_refresh_summary(None, None, 0),
            "测速完成：暂未发现可用直连路径，将按需走原线路"
        );
    }

    #[test]
    fn service_close_wakes_warmup_waiter_immediately() {
        let svc = Arc::new(Service::default());
        let waiter_svc = Arc::clone(&svc);
        let closer_svc = Arc::clone(&svc);
        let started = Instant::now();
        let waiter =
            thread::spawn(move || waiter_svc.wait_for_stop_or_timeout(Duration::from_secs(300)));
        thread::sleep(Duration::from_millis(30));
        closer_svc.close();
        assert!(waiter.join().unwrap());
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn anycast_pool_ips_are_all_cloudflare_and_augment_respects_exclusions() {
        let pool_addrs = cf_anycast_pool_addrs();
        assert_eq!(pool_addrs.len(), 6);
        for addr in &pool_addrs {
            assert!(cloudflare(addr.ip()), "not in CF RANGES: {addr}");
        }

        let svc = Service::default();
        let cf_origin: SocketAddr = "104.16.123.96:443".parse().unwrap();
        let non_cf_ip: SocketAddr = "1.2.3.4:443".parse().unwrap();

        // Disabled -> unchanged
        let (res, dns_len) = svc.augment_cf_addresses("site.example.org", vec![cf_origin], false);
        assert_eq!(res, vec![cf_origin]);
        assert_eq!(dns_len, 1);

        // Ineligible CF control host -> unchanged even when enabled
        let (res, dns_len) = svc.augment_cf_addresses("www.cloudflare.com", vec![cf_origin], true);
        assert_eq!(res, vec![cf_origin]);
        assert_eq!(dns_len, 1);

        // Non-CF IP (Enterprise/BYOIP) -> unchanged even when enabled
        let (res, dns_len) =
            svc.augment_cf_addresses("enterprise.example.org", vec![non_cf_ip], true);
        assert_eq!(res, vec![non_cf_ip]);
        assert_eq!(dns_len, 1);

        // Enabled standard CF host -> DNS origin stays at index 0, distinct pool IPs appended (max +4, total <= 6)
        let (res, dns_len) = svc.augment_cf_addresses("site.example.org", vec![cf_origin], true);
        assert_eq!(dns_len, 1);
        assert_eq!(res[0], cf_origin);
        assert_eq!(res.len(), 5);
        for addr in &res[1..] {
            assert!(pool_addrs.contains(addr));
        }

        // Marked excluded -> reverts to DNS-only immediately
        svc.mark_pool_excluded("site.example.org", POOL_EXCLUDED_TTL);
        let (res, dns_len) = svc.augment_cf_addresses("site.example.org", vec![cf_origin], true);
        assert_eq!(res, vec![cf_origin]);
        assert_eq!(dns_len, 1);
    }
}
