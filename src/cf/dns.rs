use super::{cloudflare, IpAddr, SocketAddr};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::Read,
    net::Ipv4Addr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const CF_RESOLVER: &str = "cloudflare-dns.com";
const ALI_RESOLVER: &str = "dns.alidns.com";
const ALI_IP_RESOLVER: &str = "223.5.5.5";
const LIMIT: u64 = 32768;

pub(super) fn fake(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if u32::from(v) >> 17 == u32::from(Ipv4Addr::new(198,18,0,0)) >> 17)
}

pub(super) fn public_ip(ip: IpAddr) -> bool {
    if fake(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v) => {
            let [a, b, _, _] = v.octets();
            let cgnat = a == 100 && (b & 0b1100_0000) == 64;
            let this_network = a == 0;
            !(this_network
                || v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || cgnat
                || v.is_broadcast()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_documentation())
        }
        IpAddr::V6(v) => {
            let first = v.segments()[0];
            let ula = (first & 0xfe00) == 0xfc00;
            let link_local = (first & 0xffc0) == 0xfe80;
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || ula || link_local)
        }
    }
}

// An unqualified name or known private suffix must never be sent to public DNS.
// The PAC also skips the resolvers themselves so WinHTTP cannot recurse into CONNECT.
pub(super) fn public_name(host: &str) -> bool {
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            suffix,
            "local"
                | "localhost"
                | "lan"
                | "internal"
                | "home"
                | "corp"
                | "localdomain"
                | "intranet"
                | "private"
                | "test"
                | "invalid"
                | "example"
                | "arpa"
                | "onion"
        )
        && !host.eq_ignore_ascii_case(CF_RESOLVER)
        && !host.eq_ignore_ascii_case(ALI_RESOLVER)
        && !host.ends_with(".localhost")
}

#[derive(Deserialize)]
#[serde(untagged)]
enum QuestionField {
    Many(Vec<Record>),
    One(Record),
}

impl QuestionField {
    fn single(&self) -> Option<&Record> {
        match self {
            Self::Many(items) if items.len() == 1 => Some(&items[0]),
            Self::Many(_) => None,
            Self::One(item) => Some(item),
        }
    }
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Question")]
    question: QuestionField,
    #[serde(rename = "Answer", default)]
    answers: Vec<Record>,
    #[serde(rename = "TC", default)]
    truncated: bool,
}
#[derive(Deserialize)]
struct Record {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    #[serde(default)]
    data: String,
    #[serde(rename = "TTL", default)]
    ttl: u32,
}

fn same(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

// Only accept A records belonging to the question or its bounded CNAME chain.
fn parse(host: &str, bytes: &[u8], accept_any: bool) -> Option<(Vec<SocketAddr>, u32)> {
    let reply: Reply = serde_json::from_slice(bytes).ok()?;
    let question = reply.question.single()?;
    if reply.status != 0 || reply.truncated || question.kind != 1 || !same(&question.name, host) {
        return None;
    }
    let mut name = host;
    let mut ttl = 300;
    let limit = if accept_any { 6 } else { 4 };
    for _ in 0..=8 {
        if let Some(alias) = reply
            .answers
            .iter()
            .find(|r| r.kind == 5 && same(&r.name, name))
        {
            ttl = ttl.min(alias.ttl);
            name = &alias.data;
            continue;
        }
        let mut found = Vec::new();
        for record in reply
            .answers
            .iter()
            .filter(|r| r.kind == 1 && same(&r.name, name))
        {
            let ip = IpAddr::V4(record.data.parse().ok()?);
            if fake(ip) {
                return None;
            }
            if !public_ip(ip) {
                continue;
            }
            ttl = ttl.min(record.ttl);
            let addr = SocketAddr::new(ip, 443);
            if (accept_any || cloudflare(ip)) && found.len() < limit && !found.contains(&addr) {
                found.push(addr);
            }
        }
        return Some((found, ttl));
    }
    None
}

fn lookup_from_mode(
    resolver: &str,
    path_with_query: &str,
    host: &str,
    accept_any: bool,
    pooled_direct: bool,
    timeout: Duration,
) -> Option<(Vec<SocketAddr>, u32)> {
    let headers = "Accept: application/dns-json\r\nAccept-Encoding: identity\r\n";
    let response = if pooled_direct {
        crate::winhttp::get_direct_pooled(resolver, path_with_query, headers, timeout)
    } else {
        crate::winhttp::get(resolver, path_with_query, headers, timeout)
    }
    .ok()?;
    if response.status != 200 || response.content_length.is_some_and(|n| n > LIMIT) {
        return None;
    }
    let mut body = Vec::new();
    response
        .reader
        .take(LIMIT + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() as u64 > LIMIT {
        return None;
    }
    parse(host, &body, accept_any)
}

fn lookup_ali(host: &str, ecs: Option<&str>, accept_any: bool) -> Option<(Vec<SocketAddr>, u32)> {
    let mut path = format!("/resolve?name={host}&type=A");
    if let Some(subnet) = ecs {
        path.push_str("&edns_client_subnet=");
        path.push_str(subnet);
    }
    let timeout = Duration::from_millis(1500);
    lookup_from_mode(ALI_RESOLVER, &path, host, accept_any, true, timeout).or_else(|| {
        ecs.is_none()
            .then(|| lookup_from_mode(ALI_IP_RESOLVER, &path, host, accept_any, true, timeout))
            .flatten()
    })
}

fn clamp_cf_ttl(ips: Vec<SocketAddr>, ttl: u32) -> (Vec<SocketAddr>, u32) {
    let clamped = if ips.is_empty() {
        ttl.clamp(60, 300)
    } else {
        ttl.clamp(30, 120)
    };
    (ips, clamped)
}

fn lookup_cf(host: &str) -> Option<(Vec<SocketAddr>, u32)> {
    if let Some((ips, ttl)) = lookup_ali(host, None, false) {
        return Some(clamp_cf_ttl(ips, ttl));
    }
    let path = format!("/dns-query?name={host}&type=A");
    lookup_from_mode(
        CF_RESOLVER,
        &path,
        host,
        false,
        true,
        Duration::from_millis(2000),
    )
    .or_else(|| {
        lookup_from_mode(
            CF_RESOLVER,
            &path,
            host,
            false,
            false,
            Duration::from_millis(2500),
        )
    })
    .map(|(ips, ttl)| clamp_cf_ttl(ips, ttl))
}

fn merge_many(
    groups: &[Option<(Vec<SocketAddr>, u32)>],
    limit: usize,
) -> Option<(Vec<SocketAddr>, u32)> {
    let mut present = Vec::with_capacity(groups.len());
    let mut ttl = u32::MAX;
    for g in groups.iter().flatten() {
        ttl = ttl.min(g.1);
        present.push(&g.0);
    }
    if present.is_empty() {
        return None;
    }
    let mut merged = Vec::with_capacity(limit);
    let max_len = present.iter().map(|v| v.len()).max().unwrap_or(0);
    for i in 0..max_len {
        for list in &present {
            if let Some(addr) = list.get(i) {
                if merged.len() < limit && !merged.contains(addr) {
                    merged.push(*addr);
                }
            }
        }
    }
    Some((merged, ttl.clamp(60, 180)))
}

fn lookup_github(host: &str) -> Option<(Vec<SocketAddr>, u32)> {
    let merged = std::thread::scope(|scope| {
        let h_jp = scope.spawn(|| lookup_ali(host, Some("202.12.27.0/24"), true));
        let h_sg = scope.spawn(|| lookup_ali(host, Some("203.119.0.0/24"), true));
        let h_hk = scope.spawn(|| lookup_ali(host, Some("202.14.67.0/24"), true));
        let def = lookup_ali(host, None, true);
        let jp = h_jp.join().ok().flatten();
        let sg = h_sg.join().ok().flatten();
        let hk = h_hk.join().ok().flatten();
        merge_many(&[def, jp, sg, hk], 6)
    });
    if merged.as_ref().is_some_and(|(ips, _)| !ips.is_empty()) {
        return merged;
    }
    lookup_from_mode(
        CF_RESOLVER,
        &format!("/dns-query?name={host}&type=A"),
        host,
        true,
        false,
        Duration::from_millis(2500),
    )
    .map(|(ips, ttl)| (ips, ttl.clamp(60, 180)))
}

struct Answer {
    expires: Instant,
    addresses: Option<Vec<SocketAddr>>,
}
type Entry = Arc<OnceLock<Answer>>;
#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<(bool, String), Entry>>);

impl Cache {
    pub(super) fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
    pub(super) fn resolve(&self, host: &str) -> Option<Vec<SocketAddr>> {
        self.cached_with(false, host, lookup_cf)
    }
    pub(super) fn resolve_github(&self, host: &str) -> Option<Vec<SocketAddr>> {
        self.cached_with(true, host, lookup_github)
    }

    pub(super) fn peek_cached(
        &self,
        accept_any: bool,
        host: &str,
    ) -> Option<Option<Vec<SocketAddr>>> {
        if !public_name(host) {
            return None;
        }
        let key = (accept_any, host.to_owned());
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|_, v| v.get().is_none_or(|r| r.expires > now));
        entries
            .get(&key)
            .and_then(|e| e.get())
            .map(|a| a.addresses.clone())
    }

    #[cfg(test)]
    pub(super) fn cached(
        &self,
        host: &str,
        query: impl FnOnce(&str) -> Option<(Vec<SocketAddr>, u32)>,
    ) -> Option<Vec<SocketAddr>> {
        self.cached_with(false, host, query)
    }

    pub(super) fn cached_with(
        &self,
        accept_any: bool,
        host: &str,
        query: impl FnOnce(&str) -> Option<(Vec<SocketAddr>, u32)>,
    ) -> Option<Vec<SocketAddr>> {
        if !public_name(host) {
            return None;
        }
        let key = (accept_any, host.to_owned());
        let entry = {
            let mut entries = self.0.lock().unwrap();
            let now = Instant::now();
            entries.retain(|_, v| v.get().is_none_or(|r| r.expires > now));
            if let Some(existing) = entries.get(&key) {
                existing.clone()
            } else {
                if entries.len() >= 1024
                    || entries.values().filter(|v| v.get().is_none()).count() >= 32
                {
                    return None;
                }
                entries.entry(key).or_default().clone()
            }
        };
        // Coalesce concurrent lookups for one origin without locking other origins.
        entry
            .get_or_init(|| {
                let (addresses, ttl) = match query(host) {
                    Some((ips, ttl)) => (Some(ips), ttl),
                    None => (None, 15),
                };
                Answer {
                    expires: Instant::now() + Duration::from_secs(ttl.into()),
                    addresses,
                }
            })
            .addresses
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fake_range_and_private_names() {
        for (ip, expected) in [
            ("198.17.255.255", false),
            ("198.18.0.0", true),
            ("198.19.255.255", true),
            ("198.20.0.0", false),
            ("::1", false),
        ] {
            assert_eq!(fake(ip.parse().unwrap()), expected);
        }
        for name in [
            "printer",
            "router.lan",
            "corp.internal",
            "home.arpa",
            "site.local",
            "cloudflare-dns.com",
            "dns.alidns.com",
            "a.invalid",
        ] {
            assert!(!public_name(name));
        }
        assert!(public_name("github.com"));
    }
    #[test]
    fn public_ip_filters_private_fake_and_reserved() {
        for (ip, expected) in [
            ("198.18.0.1", false),
            ("100.64.0.1", false),
            ("100.127.255.254", false),
            ("100.128.0.1", true),
            ("127.0.0.1", false),
            ("10.0.0.1", false),
            ("192.168.1.1", false),
            ("172.16.0.1", false),
            ("169.254.1.1", false),
            ("192.0.2.1", false),
            ("20.247.166.64", true),
            ("140.82.113.4", true),
            ("::1", false),
            ("fe80::1", false),
            ("fc00::1", false),
            ("2606:4700::1", true),
        ] {
            assert_eq!(public_ip(ip.parse().unwrap()), expected, "{ip}");
        }
    }
    #[test]
    fn parses_alidns_and_cloudflare_json_with_public_ip_filtering() {
        let cf_reply = br#"{"Status":0,"Question":[{"name":"github.com","type":1}],"Answer":[
          {"name":"github.com","type":1,"TTL":45,"data":"127.0.0.1"},
          {"name":"github.com","type":1,"TTL":45,"data":"20.205.243.166"}]}"#;
        let ali_reply =
            br#"{"Status":0,"TC":false,"Question":{"name":"github.com.","type":1},"Answer":[
          {"name":"github.com.","TTL":20,"type":1,"data":"20.247.166.64"},
          {"name":"github.com.","TTL":20,"type":1,"data":"10.0.0.5"}]}"#;
        let parsed_cf = parse("github.com", cf_reply, true);
        let parsed_ali = parse("github.com", ali_reply, true);
        assert_eq!(
            parsed_cf,
            Some((vec!["20.205.243.166:443".parse().unwrap()], 45))
        );
        assert_eq!(
            parsed_ali,
            Some((vec!["20.247.166.64:443".parse().unwrap()], 20))
        );
        assert_eq!(
            merge_many(&[parsed_ali, parsed_cf], 4),
            Some((
                vec![
                    "20.247.166.64:443".parse().unwrap(),
                    "20.205.243.166:443".parse().unwrap(),
                ],
                60
            ))
        );
    }

    #[test]
    fn merge_many_interleaves_deduplicates_caps_and_clamps_ttl() {
        let a = Some((
            vec![
                "20.6.7.17:443".parse().unwrap(),
                "20.205.243.166:443".parse().unwrap(),
            ],
            120,
        ));
        let b = Some((
            vec![
                "20.27.163.208:443".parse().unwrap(),
                "20.6.7.17:443".parse().unwrap(),
            ],
            25,
        ));
        let c = Some((
            vec![
                "20.205.243.166:443".parse().unwrap(),
                "140.82.113.4:443".parse().unwrap(),
            ],
            240,
        ));
        let d = Some((
            vec![
                "20.247.166.64:443".parse().unwrap(),
                "140.82.114.4:443".parse().unwrap(),
                "140.82.121.4:443".parse().unwrap(),
            ],
            90,
        ));
        let (merged, ttl) = merge_many(&[a, b, c, d, None], 6).unwrap();
        assert_eq!(ttl, 60);
        assert_eq!(
            merged,
            vec![
                "20.6.7.17:443".parse().unwrap(),
                "20.27.163.208:443".parse().unwrap(),
                "20.205.243.166:443".parse().unwrap(),
                "20.247.166.64:443".parse().unwrap(),
                "140.82.113.4:443".parse().unwrap(),
                "140.82.114.4:443".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn peek_cached_hits_without_triggering_lookup_and_respects_ttl() {
        let cache = Cache::default();
        assert_eq!(cache.peek_cached(false, "example.com"), None);
        assert_eq!(cache.peek_cached(false, "router.lan"), None);

        cache.cached_with(false, "example.com", |_| Some((vec![], 60)));
        assert_eq!(cache.peek_cached(false, "example.com"), Some(Some(vec![])));
        assert_eq!(cache.peek_cached(true, "example.com"), None);

        let gh_ip: SocketAddr = "20.27.163.208:443".parse().unwrap();
        cache.cached_with(true, "github.com", |_| Some((vec![gh_ip], 60)));
        assert_eq!(
            cache.peek_cached(true, "github.com"),
            Some(Some(vec![gh_ip]))
        );
        assert_eq!(cache.peek_cached(false, "github.com"), None);
    }
    #[test]
    fn only_validated_answers() {
        let reply = br#"{"Status":0,"Question":[{"name":"Origin.COM.","type":1}],"Answer":[
          {"name":"origin.com","type":5,"TTL":12,"data":"cdn.net."},
          {"name":"else.net","type":1,"TTL":8,"data":"104.16.1.2"},
          {"name":"cdn.net","type":1,"TTL":90,"data":"104.16.1.1"},
          {"name":"cdn.net","type":1,"TTL":90,"data":"104.16.1.1"},
          {"name":"cdn.net","type":1,"TTL":25,"data":"10.0.0.1"}]}"#;
        assert_eq!(
            parse("origin.com", reply, false),
            Some((vec!["104.16.1.1:443".parse().unwrap()], 12))
        );
        assert!(parse("other.com", reply, false).is_none());
        assert!(parse("origin.com", b"garbage", false).is_none());
    }
    #[test]
    fn cache_distinguishes_miss_and_failure() {
        let cache = Cache::default();
        assert_eq!(
            cache.cached("example.com", |_| Some((vec![], 30))),
            Some(vec![])
        );
        assert_eq!(cache.cached("example.com", |_| panic!()), Some(vec![]));
        assert_eq!(cache.cached("other.net", |_| None), None);
        assert_eq!(cache.cached("router.lan", |_| panic!()), None);
    }
    #[test]
    fn cache_clear_drops_entries_for_fresh_lookup() {
        let cache = Cache::default();
        let first: SocketAddr = "104.16.1.1:443".parse().unwrap();
        let second: SocketAddr = "104.16.1.2:443".parse().unwrap();
        assert_eq!(
            cache.cached("refresh.cloudflare.com", |_| Some((vec![first], 60))),
            Some(vec![first])
        );
        assert_eq!(
            cache.peek_cached(false, "refresh.cloudflare.com"),
            Some(Some(vec![first]))
        );
        cache.clear();
        assert_eq!(cache.peek_cached(false, "refresh.cloudflare.com"), None);
        assert_eq!(
            cache.cached("refresh.cloudflare.com", |_| Some((vec![second], 60))),
            Some(vec![second])
        );
    }
}
