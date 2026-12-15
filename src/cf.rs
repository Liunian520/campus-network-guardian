use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

mod dns;
mod report;
mod system;
use report::{Attempt, Baseline, Choice, Outcome, Results};
pub use system::{count, enabled, poll, report, restore, toggle};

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

    // Establish the entire upstream tunnel before acknowledging CONNECT locally.
    // Never replay application data or forward the browser's proxy headers.
    fn connect(&self, host: &str) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write!(
            stream,
            "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
        )?;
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

fn pac(port: u16, upstream: Option<&Upstream>) -> String {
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
    format!(
        r#"function FindProxyForURL(url, host) {{
 host=host.toLowerCase();
 if (host=="localhost" || host=="::1" || host=="[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host)) return "DIRECT";
 {bypass}
 var standard="{default}";
 if (!/^(https|wss):\/\//i.test(url) || isPlainHostName(host) || /^[0-9.]+$/.test(host) || /\.local$/i.test(host)) return standard;
 var authority=url.split('/')[2];
 if (authority.indexOf(':')>=0 && !/:443$/.test(authority)) return standard;
 if (host=="cloudflare-dns.com" || /\.(localhost|lan|internal|home|corp|localdomain|intranet|private|test|invalid|example|arpa|onion)$/i.test(host)) return standard;
 var ip=dnsResolve(host);
 if (ip && (isInNet(ip,'198.18.0.0','255.254.0.0') || {checks})) return "PROXY 127.0.0.1:{port}; {default}";
 return standard;
}}"#
    )
}

#[derive(Default)]
struct Service {
    url: String,
    upstream: Option<Upstream>,
    dns: dns::Cache,
    fake: AtomicUsize,
    unresolved: AtomicUsize,
    responses: Mutex<HashMap<IpAddr, (Instant, u64)>>,
    results: Mutex<Results>,
    wake: std::sync::OnceLock<SocketAddr>,
    stop: AtomicBool,
    active: AtomicUsize,
    pending: AtomicUsize,

    history: Mutex<HashMap<IpAddr, (Instant, u64)>>,
}

impl Service {
    // Only penalize recent failures and jitter. A cold address gets an equal chance.
    fn sample(&self, ip: IpAddr, ms: Option<u64>) -> u64 {
        let mut history = self.history.lock().unwrap();
        history.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(90));
        if history.len() >= 512 {
            history.clear();
        }
        let value = ms.unwrap_or(500);
        let prev = history.get(&ip).map_or(value, |x| x.1);
        history.insert(ip, (Instant::now(), (prev * 3 + value) / 4));
        prev.saturating_sub(value).min(35) / 2
    }

    fn response(&self, ip: IpAddr, elapsed: Option<Duration>) {
        let mut map = self.responses.lock().unwrap();
        if map.len() >= 512 {
            map.clear();
        }
        let sample = elapsed.map_or(2000, |d| d.as_millis().min(2000) as u64);
        let prev = map
            .get(&ip)
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(90))
            .map_or(sample, |x| x.1);
        map.insert(ip, (Instant::now(), (prev + sample) / 2));
    }

    fn delays(&self, addresses: &[SocketAddr]) -> HashMap<IpAddr, u64> {
        let mut map = self.responses.lock().unwrap();
        map.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(90));
        let best = addresses
            .iter()
            .filter_map(|a| map.get(&a.ip()).map(|v| v.1))
            .min()
            .unwrap_or(0);
        addresses
            .iter()
            .filter_map(|a| {
                let ip = a.ip();
                let measured = map.get(&ip)?.1;
                let penalty = if measured >= 1500 {
                    35
                } else {
                    (measured.saturating_sub(best) / 4).min(35)
                };
                Some((ip, penalty))
            })
            .collect()
    }

    fn race(
        self: &Arc<Self>,
        addresses: Vec<SocketAddr>,
    ) -> io::Result<(TcpStream, Duration, Arc<Baseline>)> {
        let baseline = Arc::new(Baseline::new(
            addresses.first().ok_or(io::ErrorKind::NotConnected)?.ip(),
        ));
        let (tx, rx) = mpsc::channel();
        let competing = addresses.len() > 1;
        let delays = self.delays(&addresses);
        for addr in addresses {
            if self
                .pending
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 128).then_some(n + 1)
                })
                .is_err()
            {
                break;
            }
            let extra = delays.get(&addr.ip()).copied().unwrap_or_default();
            let tx = tx.clone();
            let svc = self.clone();
            let reference = baseline.clone();
            if thread::Builder::new()
                .spawn(move || {
                    let start = Instant::now();
                    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3));
                    let elapsed = start.elapsed();
                    if addr.ip() == reference.ip {
                        // The first address can finish after the winning connection.
                        // No additional probe or wait on the forwarding path.
                        let _ = reference.elapsed.set(stream.is_ok().then_some(elapsed));
                    }
                    let penalty = extra
                        + svc.sample(
                            addr.ip(),
                            stream.is_ok().then_some(elapsed.as_millis() as u64),
                        );
                    if let Ok(s) = stream {
                        if competing && penalty > 0 {
                            thread::sleep(Duration::from_millis(penalty));
                        }
                        let _ = tx.send((s, elapsed));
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
        let (stream, elapsed) = rx.recv().map_err(|_| io::ErrorKind::NotConnected)?;
        Ok((stream, elapsed, baseline))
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
        let mut addresses = Vec::new();
        let mut synthetic = None;

        for addr in (host.as_str(), 443).to_socket_addrs().into_iter().flatten() {
            if dns::fake(addr.ip()) {
                synthetic = Some(addr);
            }
            if cloudflare(addr.ip()) && addresses.len() < 4 && !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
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
        let candidates = addresses.len();
        let mut attempt = (candidates > 0).then(|| Attempt::new(&self.results));
        let selected = if candidates > 0 {
            self.race(addresses).ok()
        } else {
            None
        };
        let (mut remote, measurement) = if let Some((socket, tcp, reference)) = selected {
            (socket, Some((tcp, reference)))
        } else {
            // A non-CF FakeIP is not a failed race. Preserve the domain for the
            // original proxy, or reconnect to the OS-resolved TUN address.
            let original = if let Some(proxy) = &self.upstream {
                proxy.connect(&host)
            } else if let Some(addr) = synthetic {
                TcpStream::connect_timeout(&addr, Duration::from_secs(4))
            } else {
                Err(io::ErrorKind::NotConnected.into())
            };
            (original?, None)
        };
        if self.stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        client.set_read_timeout(None)?;
        client.set_write_timeout(None)?;
        client.set_nodelay(true)?;
        remote.set_nodelay(true)?;
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let Some((tcp, reference)) = measurement else {
            if let Some(a) = attempt.take() {
                a.finish(Outcome::Fallback);
            }
            remote.write_all(&buffered)?;
            return relay(client, remote);
        };
        // The virtual adapter may acknowledge TCP locally. Time only the first
        // round trip, forwarding the encrypted bytes unchanged and exactly once.
        let ip = remote.peer_addr()?.ip();

        let mut first = [0u8; 8192];
        client.set_read_timeout(Some(Duration::from_secs(15)))?;
        let payload = if buffered.is_empty() {
            let n = client.read(&mut first)?;
            if n == 0 {
                return Ok(());
            }
            &first[..n]
        } else {
            &buffered
        };
        client.set_read_timeout(None)?;
        let started = Instant::now();
        remote.write_all(payload)?;
        remote.set_read_timeout(Some(Duration::from_secs(15)))?;
        relay_observed(client, remote, |received| {
            let elapsed = started.elapsed();
            self.response(ip, received.then_some(elapsed));
            if received {
                if let Some(a) = attempt.take() {
                    a.finish(Outcome::Selected(Choice {
                        ip,
                        candidates,
                        tcp,
                        reference,
                        first: elapsed,
                        observed: Instant::now(),
                    }));
                }
            }
        })
    }

    fn close(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(addr) = self.wake.get() {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(100));
        }
    }

    fn listen(self: &Arc<Self>, listener: TcpListener, path: String) -> io::Result<()> {
        let _ = self.wake.set(listener.local_addr()?);
        let script = Arc::new(pac(listener.local_addr()?.port(), self.upstream.as_ref()));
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
        Ok(())
    }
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
    #[test]
    fn response_delay_favors_faster_peer() {
        let s = Service::default();
        let a: SocketAddr = "104.16.1.1:443".parse().unwrap();
        let b: SocketAddr = "104.16.1.2:443".parse().unwrap();
        s.response(a.ip(), Some(Duration::from_millis(300)));
        s.response(b.ip(), Some(Duration::from_millis(80)));
        let delays = s.delays(&[a, b]);
        assert_eq!(delays[&b.ip()], 0);
        assert_eq!(delays[&a.ip()], 35);
    }
    #[test]
    fn failure_penalty_decays() {
        let svc = Service::default();
        let ip = "104.16.1.1".parse().unwrap();
        svc.sample(ip, None);
        assert!(svc.sample(ip, Some(10)) > 0);
        for _ in 0..30 {
            svc.sample(ip, Some(10));
        }
        assert_eq!(svc.sample(ip, Some(10)), 0);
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
        let (outgoing, _, _) = svc.race(vec![listener.local_addr().unwrap()]).unwrap();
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
                results.display(svc.unresolved.load(Ordering::Relaxed))
            );
        }
        svc.close();
        let results = svc.results.lock().unwrap();
        assert!(ok);
        assert_eq!(results.success, 3);
        assert_eq!(results.display(0)[1], "100%");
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
        let script = pac(5555, Some(&proxy));
        assert!(script.contains("127.0.0.1:5555; PROXY 127.0.0.1:8080"));
        assert!(script.contains("*.example.com"));
        assert!(!script.contains("; DIRECT"));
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
}
