use super::{cloudflare, IpAddr, SocketAddr};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::Read,
    net::Ipv4Addr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const RESOLVER: &str = "cloudflare-dns.com";
const LIMIT: u64 = 32768;

pub(super) fn fake(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if u32::from(v) >> 17 == u32::from(Ipv4Addr::new(198,18,0,0)) >> 17)
}

// An unqualified name or known private suffix must never be sent to public DNS.
// The PAC also skips the resolver itself so WinHTTP cannot recurse into CONNECT.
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
        && host != RESOLVER
        && !host.ends_with(".localhost")
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Question")]
    question: Vec<Record>,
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
fn parse(host: &str, bytes: &[u8]) -> Option<(Vec<SocketAddr>, u32)> {
    let reply: Reply = serde_json::from_slice(bytes).ok()?;
    if reply.status != 0
        || reply.truncated
        || reply.question.len() != 1
        || reply.question[0].kind != 1
        || !same(&reply.question[0].name, host)
    {
        return None;
    }
    let mut name = host;
    let mut ttl = 60;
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
            ttl = ttl.min(record.ttl);
            let addr = SocketAddr::new(ip, 443);
            if cloudflare(ip) && found.len() < 4 && !found.contains(&addr) {
                found.push(addr);
            }
        }
        return Some((found, ttl));
    }
    None
}

fn lookup(host: &str) -> Option<(Vec<SocketAddr>, u32)> {
    let response = crate::winhttp::get(
        RESOLVER,
        &format!("/dns-query?name={host}&type=A"),
        "Accept: application/dns-json\r\nAccept-Encoding: identity\r\n",
        Duration::from_millis(3500),
    )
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
    parse(host, &body)
}

struct Answer {
    expires: Instant,
    addresses: Option<Vec<SocketAddr>>,
}
type Entry = Arc<OnceLock<Answer>>;
#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<String, Entry>>);

impl Cache {
    pub(super) fn resolve(&self, host: &str) -> Option<Vec<SocketAddr>> {
        self.cached(host, lookup)
    }

    pub(super) fn cached(
        &self,
        host: &str,
        query: impl FnOnce(&str) -> Option<(Vec<SocketAddr>, u32)>,
    ) -> Option<Vec<SocketAddr>> {
        if !public_name(host) {
            return None;
        }
        let entry = {
            let mut entries = self.0.lock().unwrap();
            let now = Instant::now();
            entries.retain(|_, v| v.get().is_none_or(|r| r.expires > now));
            if let Some(existing) = entries.get(host) {
                existing.clone()
            } else {
                if entries.len() >= 512
                    || entries.values().filter(|v| v.get().is_none()).count() >= 12
                {
                    return None;
                }
                entries.entry(host.to_owned()).or_default().clone()
            }
        };
        // Coalesce concurrent lookups for one origin without locking other origins.
        entry
            .get_or_init(|| {
                let (addresses, ttl) = match query(host) {
                    Some((ips, ttl)) => (Some(ips), ttl),
                    None => (None, 3),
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
            "a.invalid",
        ] {
            assert!(!public_name(name));
        }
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
            parse("origin.com", reply),
            Some((vec!["104.16.1.1:443".parse().unwrap()], 12))
        );
        assert!(parse("other.com", reply).is_none());
        assert!(parse("origin.com", b"garbage").is_none());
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
}
