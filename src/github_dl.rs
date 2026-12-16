use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_REDIRECTS: usize = 6;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const PROBE_BYTES: u64 = 64 * 1024;
const RANGE_THRESHOLD: u64 = 512 * 1024;
const FOUR_THREAD_THRESHOLD: u64 = 4 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MIRROR_CACHE_TTL: Duration = Duration::from_secs(300);

const MIRRORS: &[(&str, &str)] = &[
    ("gh-proxy.com", "gh-proxy.com"),
    ("ghfast.top", "ghfast.top"),
    ("gh-proxy.org", "gh-proxy.org"),
    ("cdn.gh-proxy.org", "cdn.gh-proxy.org"),
    ("edgeone.gh-proxy.org", "edgeone.gh-proxy.org"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub host: String,
    pub path: String,
}

impl Url {
    fn as_https(&self) -> String {
        format!("https://{}{}", self.host, self.path)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub download_url: Url,
    pub copy_url: String,
    pub filename: String,
    pub is_repo: bool,
    pub allow_mirrors: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub active: bool,
    pub status: String,
    pub detail: String,
    pub saved_path: Option<PathBuf>,
}

struct DownloadManager {
    generation: u64,
    active: bool,
    cancel: Arc<AtomicBool>,
    status: String,
    detail: String,
    saved_path: Option<PathBuf>,
    last_speed_at: Option<Instant>,
    last_speed_bytes: u64,
    speed_bps: u64,
}

impl Default for DownloadManager {
    fn default() -> Self {
        Self {
            generation: 0,
            active: false,
            cancel: Arc::new(AtomicBool::new(false)),
            status: "就绪 · 文件将保存到「下载」目录。".into(),
            detail: "粘贴链接后可直接多线程下载，或一键复制镜像链接 / git clone 命令。".into(),
            saved_path: None,
            last_speed_at: None,
            last_speed_bytes: 0,
            speed_bps: 0,
        }
    }
}

static MANAGER: OnceLock<Mutex<DownloadManager>> = OnceLock::new();
static BEST_MIRROR: Mutex<Option<(Instant, &'static str)>> = Mutex::new(None);

fn manager() -> &'static Mutex<DownloadManager> {
    MANAGER.get_or_init(|| Mutex::new(DownloadManager::default()))
}

trait Transport: Sync {
    fn get(
        &self,
        url: &Url,
        range: Option<(u64, u64)>,
        timeout: Duration,
        direct: bool,
    ) -> io::Result<crate::winhttp::Response>;
}

struct WinHttpTransport;

impl Transport for WinHttpTransport {
    fn get(
        &self,
        url: &Url,
        range: Option<(u64, u64)>,
        timeout: Duration,
        direct: bool,
    ) -> io::Result<crate::winhttp::Response> {
        let mut headers = String::from("Accept: */*\r\nAccept-Encoding: identity\r\n");
        if let Some((start, end)) = range {
            if start > end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid byte range",
                ));
            }
            headers.push_str(&format!("Range: bytes={start}-{end}\r\n"));
        }
        if direct {
            if let Ok(resp) = crate::winhttp::get_direct(&url.host, &url.path, &headers, timeout) {
                return Ok(resp);
            }
        }
        crate::winhttp::get(&url.host, &url.path, &headers, timeout)
    }
}

pub fn downloads_dir() -> Result<PathBuf, String> {
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(profile).join("Downloads"));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(local).join("Downloads"));
    }
    Err("无法定位当前用户的「下载」目录。".into())
}

pub fn snapshot() -> Snapshot {
    let mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
    Snapshot {
        active: mgr.active,
        status: mgr.status.clone(),
        detail: mgr.detail.clone(),
        saved_path: mgr.saved_path.clone(),
    }
}

pub fn set_notice(status: &str, detail: &str) {
    let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
    if !mgr.active {
        mgr.status = status.to_string();
        mgr.detail = detail.to_string();
    }
}

pub fn cancel() {
    let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
    if mgr.active {
        mgr.cancel.store(true, Ordering::Release);
        mgr.generation = mgr.generation.wrapping_add(1);
        mgr.active = false;
        mgr.status = "已取消下载".into();
        mgr.detail = "已停止当前任务并清理临时文件。".into();
        mgr.last_speed_at = None;
        mgr.last_speed_bytes = 0;
        mgr.speed_bps = 0;
    }
}

pub fn accelerated_command(raw_url: &str) -> Result<(String, String), String> {
    let parsed = parse_github_url(raw_url)?;
    if !parsed.allow_mirrors {
        return Err(
            "该链接包含临时签名，不支持第三方镜像，请直接点击「开始下载」进行多线程直连。".into(),
        );
    }
    let mirror = cached_mirror();
    if parsed.is_repo {
        Ok((
            format!("git clone https://{mirror}/{}", parsed.copy_url),
            format!("已复制 git clone 加速命令（{mirror}）"),
        ))
    } else {
        Ok((
            format!("https://{mirror}/{}", parsed.copy_url),
            format!("已复制镜像加速链接（{mirror}）"),
        ))
    }
}

pub fn start(raw_url: &str) -> Result<(), String> {
    let parsed = parse_github_url(raw_url)?;
    let dir = downloads_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建下载目录：{e}"))?;

    let (gen_id, cancel_flag) = {
        let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
        if mgr.active {
            return Err("已有下载任务正在进行，请先取消或等待完成。".into());
        }
        mgr.generation = mgr.generation.wrapping_add(1);
        mgr.active = true;
        mgr.cancel = Arc::new(AtomicBool::new(false));
        mgr.status = "正在测速选择镜像与线路…".into();
        mgr.detail = format!("目标文件：{}", parsed.filename);
        mgr.saved_path = None;
        mgr.last_speed_at = None;
        mgr.last_speed_bytes = 0;
        mgr.speed_bps = 0;
        (mgr.generation, mgr.cancel.clone())
    };

    thread::Builder::new()
        .name("github-dl".into())
        .spawn(move || {
            run_download(&parsed, &dir, &WinHttpTransport, gen_id, &cancel_flag);
        })
        .map_err(|e| {
            let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
            if mgr.generation == gen_id {
                mgr.active = false;
                mgr.status = "启动下载线程失败".into();
                mgr.detail = e.to_string();
            }
            format!("无法启动下载线程：{e}")
        })?;

    Ok(())
}

fn cached_mirror() -> &'static str {
    let mut guard = BEST_MIRROR.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, host)) = *guard {
        if at.elapsed() < MIRROR_CACHE_TTL {
            return host;
        }
        *guard = None;
    }
    MIRRORS[0].1
}

fn remember_mirror(mirror: &'static str) {
    let mut guard = BEST_MIRROR.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((Instant::now(), mirror));
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|seg| {
            !seg.is_empty()
                && seg.len() <= 63
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn strip_quotes(input: &str) -> &str {
    let s = input.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].trim()
    } else {
        s
    }
}

fn has_prefix_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn parse_raw_url(value: &str) -> Result<Url, String> {
    if value.len() > 8192
        || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || value.contains(['\\', '#'])
    {
        return Err("链接格式无效，包含不支持的字符或过长。".into());
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("HTTPS://"))
        .ok_or_else(|| {
            if has_prefix_ignore_ascii_case(value, "http://") {
                "仅支持 HTTPS 协议的 GitHub 链接。".to_string()
            } else {
                "请输入完整的 https:// GitHub 链接。".to_string()
            }
        })?;
    let (authority, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') || authority.contains(':') {
        return Err("不支持带用户名或自定义端口的链接。".into());
    }
    let host = authority.to_ascii_lowercase();
    if !is_valid_host(&host) {
        return Err("链接域名格式无效。".into());
    }
    Ok(Url { host, path })
}

fn extract_query_filename(query: &str) -> Option<String> {
    for param in query.split('&') {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if !k.eq_ignore_ascii_case("response-content-disposition") {
            continue;
        }
        let decoded = percent_decode(v);
        for part in decoded.split(';') {
            let trimmed = part.trim();
            if let Some(name) = trimmed
                .strip_prefix("filename=")
                .or_else(|| trimmed.strip_prefix("FILENAME="))
            {
                let clean = strip_quotes(name);
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let decoded = percent_decode(raw);
    let mut name: String = decoded
        .chars()
        .map(|c| {
            if c < ' ' || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    name = name.trim().trim_end_matches(['.', ' ']).to_string();
    if name.chars().count() > 180 {
        let mut cut = 0;
        for (idx, (pos, _)) in name.char_indices().enumerate() {
            if idx == 180 {
                cut = pos;
                break;
            }
        }
        if cut > 0 {
            name.truncate(cut);
            name = name.trim().trim_end_matches(['.', ' ']).to_string();
        }
    }
    if name.is_empty() || name == "." || name == ".." {
        return fallback.to_string();
    }
    let stem = name.split('.').next().unwrap_or("");
    let reserved = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        return format!("_{name}");
    }
    name
}

pub(crate) fn parse_github_url(input: &str) -> Result<ParsedUrl, String> {
    let trimmed = strip_quotes(input);
    if trimmed.is_empty() {
        return Err("请先粘贴 GitHub 链接。".into());
    }
    let normalized = if [
        "github.com/",
        "raw.githubusercontent.com/",
        "codeload.github.com/",
        "gist.githubusercontent.com/",
    ]
    .iter()
    .any(|prefix| has_prefix_ignore_ascii_case(trimmed, prefix))
    {
        format!("https://{trimmed}")
    } else {
        trimmed.to_string()
    };

    let url = parse_raw_url(&normalized)?;
    let (path_only, query) = url
        .path
        .split_once('?')
        .map_or((url.path.as_str(), None), |(p, q)| (p, Some(q)));
    let segments: Vec<&str> = path_only
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if segments.iter().any(|s| *s == "." || *s == "..") {
        return Err("链接路径不合法。".into());
    }

    match url.host.as_str() {
        "github.com" | "www.github.com" => {
            if segments.len() < 2 {
                return Err(
                    "请提供具体的 GitHub 仓库或文件链接，例如 https://github.com/owner/repo"
                        .into(),
                );
            }
            let owner = segments[0];
            let repo_raw = segments[1];
            if matches!(
                owner.to_ascii_lowercase().as_str(),
                "settings"
                    | "issues"
                    | "pulls"
                    | "notifications"
                    | "explore"
                    | "marketplace"
                    | "sponsors"
                    | "login"
                    | "signup"
                    | "search"
                    | "topics"
                    | "orgs"
                    | "users"
                    | "about"
                    | "features"
                    | "pricing"
            ) {
                return Err("该链接为 GitHub 站点页面，不支持加速下载。".into());
            }
            if segments.len() == 2 {
                let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
                if repo.is_empty() {
                    return Err("仓库名称无效。".into());
                }
                let download_url = Url {
                    host: "github.com".into(),
                    path: format!("/{owner}/{repo}/archive/HEAD.zip"),
                };
                let copy_url = format!("https://github.com/{owner}/{repo}.git");
                let filename = sanitize_filename(&format!("{repo}-HEAD.zip"), "repo-HEAD.zip");
                return Ok(ParsedUrl {
                    download_url,
                    copy_url,
                    filename,
                    is_repo: true,
                    allow_mirrors: true,
                });
            }

            let kind = segments[2];
            if kind == "blob" && segments.len() >= 5 {
                let raw_path = format!("/{owner}/{repo_raw}/{}", segments[3..].join("/"));
                let download_url = Url {
                    host: "raw.githubusercontent.com".into(),
                    path: raw_path,
                };
                let copy_url = download_url.as_https();
                let filename = sanitize_filename(segments.last().unwrap(), "download.bin");
                return Ok(ParsedUrl {
                    download_url,
                    copy_url,
                    filename,
                    is_repo: false,
                    allow_mirrors: true,
                });
            }

            let supported = match kind {
                "releases" => {
                    (segments.get(3) == Some(&"download") && segments.len() >= 6)
                        || (segments.get(3) == Some(&"latest")
                            && segments.get(4) == Some(&"download")
                            && segments.len() >= 6)
                }
                "raw" => segments.len() >= 5,
                "archive" => segments.len() >= 4,
                "zipball" | "tarball" => true,
                _ => false,
            };
            if !supported {
                return Err(
                    "该 GitHub 页面不是直接下载地址；请粘贴具体文件链接（Release/Raw/Blob/Archive）或仓库主页地址。"
                        .into(),
                );
            }

            let fallback = match kind {
                "zipball" => format!("{repo_raw}-archive.zip"),
                "tarball" => format!("{repo_raw}-archive.tar.gz"),
                _ => "download.bin".into(),
            };
            let raw_name = if matches!(kind, "zipball" | "tarball") && segments.len() == 3 {
                fallback.as_str()
            } else {
                segments.last().unwrap_or(&fallback.as_str())
            };
            let download_url = Url {
                host: "github.com".into(),
                path: url.path.clone(),
            };
            let copy_url = download_url.as_https();
            let filename = sanitize_filename(raw_name, &fallback);
            Ok(ParsedUrl {
                download_url,
                copy_url,
                filename,
                is_repo: false,
                allow_mirrors: true,
            })
        }
        "raw.githubusercontent.com" | "codeload.github.com" | "gist.githubusercontent.com" => {
            if segments.len() < 3 {
                return Err("GitHub 文件链接不完整。".into());
            }
            let filename = if url.host == "codeload.github.com" && segments.len() >= 4 {
                let tail = segments.last().unwrap();
                match segments[2] {
                    "zip" => sanitize_filename(&format!("{}-{tail}.zip", segments[1]), "archive.zip"),
                    "tar.gz" => {
                        sanitize_filename(&format!("{}-{tail}.tar.gz", segments[1]), "archive.tar.gz")
                    }
                    "legacy.zip" => {
                        sanitize_filename(&format!("{}-{tail}.zip", segments[1]), "archive.zip")
                    }
                    "legacy.tar.gz" => {
                        sanitize_filename(&format!("{}-{tail}.tar.gz", segments[1]), "archive.tar.gz")
                    }
                    _ => sanitize_filename(tail, "download.bin"),
                }
            } else {
                sanitize_filename(segments.last().unwrap(), "download.bin")
            };
            let copy_url = url.as_https();
            Ok(ParsedUrl {
                download_url: url,
                copy_url,
                filename,
                is_repo: false,
                allow_mirrors: true,
            })
        }
        "release-assets.githubusercontent.com" | "objects.githubusercontent.com" => {
            if segments.is_empty() {
                return Err("GitHub 资源链接不完整。".into());
            }
            let from_query = query.and_then(extract_query_filename);
            let raw_name = from_query
                .as_deref()
                .unwrap_or_else(|| segments.last().unwrap());
            let filename = sanitize_filename(raw_name, "github-asset.bin");
            let copy_url = url.as_https();
            Ok(ParsedUrl {
                download_url: url,
                copy_url,
                filename,
                is_repo: false,
                allow_mirrors: false,
            })
        }
        _ => Err(
            "仅支持 GitHub 相关域名（github.com、raw.githubusercontent.com、codeload.github.com 等）。"
                .into(),
        ),
    }
}

#[derive(Clone, Debug)]
struct RouteCandidate {
    label: &'static str,
    mirror_host: Option<&'static str>,
    initial_url: Url,
    resolved_url: Option<Url>,
    supports_range: bool,
    total: Option<u64>,
}

fn build_candidates(parsed: &ParsedUrl) -> Vec<RouteCandidate> {
    let mut candidates = Vec::new();
    let target = parsed.download_url.as_https();
    if parsed.allow_mirrors {
        for &(label, host) in MIRRORS {
            candidates.push(RouteCandidate {
                label,
                mirror_host: Some(host),
                initial_url: Url {
                    host: host.into(),
                    path: format!("/{target}"),
                },
                resolved_url: None,
                supports_range: false,
                total: None,
            });
        }
    }
    candidates.push(RouteCandidate {
        label: "GitHub 官方直连",
        mirror_host: None,
        initial_url: parsed.download_url.clone(),
        resolved_url: None,
        supports_range: false,
        total: None,
    });
    candidates
}

fn allowed_redirect_host(mirror_host: Option<&str>, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if mirror_host.is_some_and(|m| m.eq_ignore_ascii_case(&host)) {
        return true;
    }
    matches!(
        host.as_str(),
        "github.com" | "githubusercontent.com" | "githubassets.com"
    ) || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
        || host.ends_with(".githubassets.com")
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "操作超时"))
}

fn fetch(
    transport: &impl Transport,
    initial: &Url,
    mirror_host: Option<&str>,
    range: Option<(u64, u64)>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> io::Result<(crate::winhttp::Response, Url)> {
    let mut url = initial.clone();
    for redirects in 0..=MAX_REDIRECTS {
        if cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "已取消"));
        }
        let response = transport.get(&url, range, remaining(deadline)?, mirror_host.is_some())?;
        remaining(deadline)?;
        if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            return Ok((response, url));
        }
        if redirects == MAX_REDIRECTS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "重定向次数过多"));
        }
        let location = response
            .location
            .as_deref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "重定向缺少目标地址"))?;
        let next = if location.starts_with('/') && !location.starts_with("//") {
            parse_raw_url(&format!("https://{}{location}", url.host))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            parse_raw_url(location).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        };
        if !allowed_redirect_host(mirror_host, &next.host) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("重定向到了非预期的域名：{}", next.host),
            ));
        }
        url = next;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "重定向次数过多"))
}

fn identity(response: &crate::winhttp::Response) -> io::Result<()> {
    if response
        .content_encoding
        .as_deref()
        .is_some_and(|enc| !enc.eq_ignore_ascii_case("identity"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "服务端返回了不支持的内容编码",
        ));
    }
    Ok(())
}

fn looks_like_html_error(filename: &str, response: &crate::winhttp::Response) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        return false;
    }
    response.content_type.as_deref().is_some_and(|ct| {
        let media = ct.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("text/html")
            || media.eq_ignore_ascii_case("application/xhtml+xml")
    })
}

fn parse_content_range(header: &str, req_start: u64, req_end: u64) -> Option<(u64, u64, u64)> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (span, total_str) = rest.split_once('/')?;
    if total_str == "*" {
        return None;
    }
    let total = total_str.trim().parse::<u64>().ok()?;
    let (s, e) = span.split_once('-')?;
    let start = s.trim().parse::<u64>().ok()?;
    let end = e.trim().parse::<u64>().ok()?;
    if start == req_start
        && end >= start
        && end <= req_end
        && total > end
        && total <= MAX_DOWNLOAD_BYTES
    {
        Some((start, end, total))
    } else {
        None
    }
}

fn probe_routes(
    candidates: &[RouteCandidate],
    filename: &str,
    transport: &impl Transport,
    cancel: &AtomicBool,
) -> Vec<RouteCandidate> {
    let results: Vec<Result<(RouteCandidate, Duration), ()>> = thread::scope(|scope| {
        let workers: Vec<_> = candidates
            .iter()
            .enumerate()
            .map(|(idx, candidate)| {
                let candidate = candidate.clone();
                scope.spawn(move || {
                    let started = Instant::now();
                    let deadline = started + PROBE_TIMEOUT;
                    let (mut response, final_url) = fetch(
                        transport,
                        &candidate.initial_url,
                        candidate.mirror_host,
                        Some((0, PROBE_BYTES - 1)),
                        deadline,
                        cancel,
                    )
                    .map_err(|_| ())?;
                    identity(&response).map_err(|_| ())?;
                    if looks_like_html_error(filename, &response) {
                        return Err(());
                    }
                    let mut supports_range = false;
                    let mut total = None;
                    let mut expected_probe = PROBE_BYTES;
                    if response.status == 206 {
                        let cr = response.content_range.as_deref().ok_or(())?;
                        let (_, end, t) = parse_content_range(cr, 0, PROBE_BYTES - 1).ok_or(())?;
                        supports_range = true;
                        total = Some(t);
                        expected_probe = end + 1;
                    } else if response.status == 200 {
                        if let Some(len) = response.content_length {
                            if len > MAX_DOWNLOAD_BYTES {
                                return Err(());
                            }
                            total = Some(len);
                            expected_probe = len.min(PROBE_BYTES);
                        }
                    } else {
                        return Err(());
                    }

                    let mut buf = [0u8; 16 * 1024];
                    let mut read_total = 0u64;
                    while read_total < expected_probe {
                        if cancel.load(Ordering::Acquire) || remaining(deadline).is_err() {
                            return Err(());
                        }
                        let to_read = (expected_probe - read_total).min(buf.len() as u64) as usize;
                        let n = response.reader.read(&mut buf[..to_read]).map_err(|_| ())?;
                        if n == 0 {
                            break;
                        }
                        read_total += n as u64;
                    }
                    if supports_range && read_total < expected_probe {
                        return Err(());
                    }
                    let mut resolved = candidate;
                    resolved.resolved_url = Some(final_url);
                    resolved.supports_range = supports_range;
                    resolved.total = total;
                    let _ = idx;
                    Ok((resolved, started.elapsed()))
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap_or(Err(())))
            .collect()
    });

    let mut available: Vec<(usize, RouteCandidate, Duration)> = results
        .into_iter()
        .enumerate()
        .filter_map(|(idx, res)| res.ok().map(|(c, elapsed)| (idx, c, elapsed)))
        .collect();
    available.sort_by_key(|(idx, _, elapsed)| (*elapsed, *idx));

    if let Some((_, first, _)) = available.first() {
        if let Some(mirror) = first.mirror_host {
            remember_mirror(mirror);
        }
    }

    let mut ranked: Vec<RouteCandidate> = available.into_iter().map(|(_, c, _)| c).collect();
    if ranked.is_empty() {
        ranked.extend(candidates.iter().cloned());
    } else if !ranked.iter().any(|c| c.mirror_host.is_none()) {
        if let Some(official) = candidates.iter().find(|c| c.mirror_host.is_none()) {
            ranked.push(official.clone());
        }
    }
    ranked
}

struct PartGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> PartGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PartGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn unique_path(dir: &Path, filename: &str) -> PathBuf {
    let first = dir.join(filename);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (filename, None),
    };
    for idx in 1..=9999 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let path = dir.join(candidate_name);
        if !path.exists() {
            return path;
        }
    }
    dir.join(format!(
        "{stem}-{}.part",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    ))
}

fn update_progress(
    gen_id: u64,
    route_label: &str,
    threads: usize,
    received: u64,
    total: Option<u64>,
) {
    let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
    if mgr.generation != gen_id || !mgr.active {
        return;
    }
    let now = Instant::now();
    match mgr.last_speed_at {
        None => {
            mgr.last_speed_at = Some(now);
            mgr.last_speed_bytes = received;
        }
        Some(prev) => {
            let elapsed = now.duration_since(prev);
            if elapsed >= Duration::from_millis(350) {
                let delta = received.saturating_sub(mgr.last_speed_bytes);
                mgr.speed_bps = ((delta as f64) / elapsed.as_secs_f64()) as u64;
                mgr.last_speed_at = Some(now);
                mgr.last_speed_bytes = received;
            }
        }
    }
    let speed = if mgr.speed_bps > 0 {
        format!(" · {}", format_speed(mgr.speed_bps))
    } else {
        String::new()
    };
    let mode = if threads > 1 {
        format!("{threads} 线程")
    } else {
        "单线程".into()
    };
    if let Some(t) = total.filter(|&v| v > 0) {
        let pct = ((received as f64 / t as f64) * 100.0).min(100.0);
        mgr.status = format!("正在下载 {pct:.1}%{speed}");
        mgr.detail = format!(
            "线路：{route_label} · {mode} · {} / {}",
            format_bytes(received),
            format_bytes(t)
        );
    } else {
        mgr.status = format!("正在下载 {}{speed}", format_bytes(received));
        mgr.detail = format!("线路：{route_label} · {mode}");
    }
}

fn download_multi_thread(
    candidate: &RouteCandidate,
    total: u64,
    threads: usize,
    part_path: &Path,
    transport: &impl Transport,
    gen_id: u64,
    cancel: &AtomicBool,
    deadline: Instant,
) -> io::Result<()> {
    {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(part_path)?;
        file.set_len(total)?;
    }
    let url = candidate
        .resolved_url
        .as_ref()
        .unwrap_or(&candidate.initial_url);
    let total_written = AtomicU64::new(0);
    let chunk = total.div_ceil(threads as u64);

    thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|idx| {
                let start = idx as u64 * chunk;
                let end = ((idx as u64 + 1) * chunk).min(total) - 1;
                let total_written = &total_written;
                scope.spawn(move || -> io::Result<u64> {
                    let (mut response, _) = fetch(
                        transport,
                        url,
                        candidate.mirror_host,
                        Some((start, end)),
                        deadline,
                        cancel,
                    )?;
                    identity(&response)?;
                    if response.status != 206 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "不支持分段下载"));
                    }
                    let cr = response.content_range.as_deref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "缺少 Content-Range")
                    })?;
                    let (r_start, r_end, r_total) = parse_content_range(cr, start, end)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "分段范围不匹配")
                        })?;
                    if r_start != start || r_end != end || r_total != total {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "分段长度不一致"));
                    }
                    let expected = end - start + 1;
                    if response.content_length.is_some_and(|len| len != expected) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "分片长度与响应头不符",
                        ));
                    }
                    let mut file = OpenOptions::new().write(true).open(part_path)?;
                    file.seek(SeekFrom::Start(start))?;
                    let mut buf = [0u8; 64 * 1024];
                    let mut seg_written = 0u64;
                    while seg_written < expected {
                        if cancel.load(Ordering::Acquire) {
                            return Err(io::Error::new(io::ErrorKind::Interrupted, "已取消"));
                        }
                        remaining(deadline)?;
                        let n = response.reader.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        let next_total = seg_written + n as u64;
                        if next_total > expected {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "分片数据超出预期长度",
                            ));
                        }
                        file.write_all(&buf[..n])?;
                        seg_written = next_total;
                        let overall =
                            total_written.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                        update_progress(gen_id, candidate.label, threads, overall, Some(total));
                    }
                    if seg_written != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "分片下载提前结束",
                        ));
                    }
                    file.flush()?;
                    Ok(seg_written)
                })
            })
            .collect();
        let mut sum = 0u64;
        for w in workers {
            sum += w
                .join()
                .map_err(|_| io::Error::other("下载线程异常退出"))??;
        }
        if sum != total {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "总字节数不完整",
            ));
        }
        Ok(())
    })
}

fn download_single_stream(
    candidate: &RouteCandidate,
    filename: &str,
    part_path: &Path,
    transport: &impl Transport,
    gen_id: u64,
    cancel: &AtomicBool,
    deadline: Instant,
) -> io::Result<u64> {
    let url = candidate
        .resolved_url
        .as_ref()
        .unwrap_or(&candidate.initial_url);
    let (mut response, _) = fetch(
        transport,
        url,
        candidate.mirror_host,
        None,
        deadline,
        cancel,
    )?;
    identity(&response)?;
    if response.status != 200 {
        return Err(io::Error::other(format!("HTTP 状态码 {}", response.status)));
    }
    if looks_like_html_error(filename, &response) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "镜像返回了网页而非目标文件",
        ));
    }
    let expected = response.content_length.or(candidate.total);
    if expected.is_some_and(|n| n > MAX_DOWNLOAD_BYTES) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "文件体积超过 4 GiB 上限",
        ));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part_path)?;
    let mut buf = [0u8; 64 * 1024];
    let mut received = 0u64;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "已取消"));
        }
        remaining(deadline)?;
        let n = response.reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        received = received
            .checked_add(n as u64)
            .filter(|&v| v <= MAX_DOWNLOAD_BYTES)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "文件体积超出上限"))?;
        file.write_all(&buf[..n])?;
        update_progress(gen_id, candidate.label, 1, received, expected);
    }
    if let Some(exp) = response.content_length {
        if received != exp {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "下载未完成，长度与服务端声明不符",
            ));
        }
    }
    file.flush()?;
    Ok(received)
}

fn run_download(
    parsed: &ParsedUrl,
    dir: &Path,
    transport: &impl Transport,
    gen_id: u64,
    cancel: &AtomicBool,
) -> Option<PathBuf> {
    let candidates = build_candidates(parsed);
    let ranked = probe_routes(&candidates, &parsed.filename, transport, cancel);
    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let final_target = unique_path(dir, &parsed.filename);
    let part_path = dir.join(format!("{}.{gen_id}.cng-part", parsed.filename));
    let mut guard = PartGuard::new(&part_path);
    let deadline = Instant::now() + DOWNLOAD_TIMEOUT;
    let mut last_err = String::from("所有线路均不可用");

    for candidate in &ranked {
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let threads = match candidate.total {
            Some(total) if candidate.supports_range && total >= RANGE_THRESHOLD => {
                if total >= FOUR_THREAD_THRESHOLD {
                    4
                } else {
                    2
                }
            }
            _ => 1,
        };

        let result = if threads > 1 {
            let total = candidate.total.unwrap();
            let multi = download_multi_thread(
                candidate, total, threads, &part_path, transport, gen_id, cancel, deadline,
            );
            match multi {
                Ok(()) => Ok(total),
                Err(_) if !cancel.load(Ordering::Acquire) => {
                    {
                        let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
                        if mgr.generation == gen_id && mgr.active {
                            mgr.status = format!("{} 分段失败，切换单线程重试…", candidate.label);
                            mgr.last_speed_at = None;
                            mgr.last_speed_bytes = 0;
                            mgr.speed_bps = 0;
                        }
                    }
                    download_single_stream(
                        candidate,
                        &parsed.filename,
                        &part_path,
                        transport,
                        gen_id,
                        cancel,
                        deadline,
                    )
                }
                Err(e) => Err(e),
            }
        } else {
            download_single_stream(
                candidate,
                &parsed.filename,
                &part_path,
                transport,
                gen_id,
                cancel,
                deadline,
            )
        };

        match result {
            Ok(bytes) => {
                let save_to = if final_target.exists() {
                    unique_path(dir, &parsed.filename)
                } else {
                    final_target.clone()
                };
                if let Err(e) = fs::rename(&part_path, &save_to) {
                    last_err = format!("无法写入目标文件：{e}");
                    continue;
                }
                guard.disarm();
                let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
                if mgr.generation == gen_id && !cancel.load(Ordering::Acquire) {
                    mgr.active = false;
                    mgr.status = format!("下载完成 · {}", format_bytes(bytes));
                    mgr.detail = format!(
                        "线路：{} · 已保存到 {}",
                        candidate.label,
                        save_to
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&parsed.filename)
                    );
                    mgr.saved_path = Some(save_to.clone());
                }
                return Some(save_to);
            }
            Err(e) => {
                last_err = format!("{}：{e}", candidate.label);
                let _ = fs::remove_file(&part_path);
            }
        }
    }

    let mut mgr = manager().lock().unwrap_or_else(|e| e.into_inner());
    if mgr.generation == gen_id && !cancel.load(Ordering::Acquire) {
        mgr.active = false;
        mgr.status = "下载失败".into();
        mgr.detail = last_err;
    }
    None
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_speed(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    let b = bps as f64;
    if b >= MIB {
        format!("{:.1} MB/s", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB/s", b / KIB)
    } else {
        format!("{bps} B/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockTransport<F>(F)
    where
        F: Fn(&Url, Option<(u64, u64)>, bool) -> io::Result<crate::winhttp::Response> + Sync;

    impl<F> Transport for MockTransport<F>
    where
        F: Fn(&Url, Option<(u64, u64)>, bool) -> io::Result<crate::winhttp::Response> + Sync,
    {
        fn get(
            &self,
            url: &Url,
            range: Option<(u64, u64)>,
            _timeout: Duration,
            direct: bool,
        ) -> io::Result<crate::winhttp::Response> {
            (self.0)(url, range, direct)
        }
    }

    fn ok_response(
        bytes: &[u8],
        range: Option<(u64, u64)>,
        content_type: Option<&str>,
    ) -> crate::winhttp::Response {
        if let Some((s, e)) = range {
            let end = e.min(bytes.len() as u64 - 1);
            let slice = bytes[s as usize..=end as usize].to_vec();
            crate::winhttp::Response {
                status: 206,
                location: None,
                content_range: Some(format!("bytes {s}-{end}/{}", bytes.len())),
                content_length: Some(slice.len() as u64),
                content_encoding: Some("identity".into()),
                content_type: content_type.map(str::to_string),
                reader: Box::new(Cursor::new(slice)),
            }
        } else {
            crate::winhttp::Response {
                status: 200,
                location: None,
                content_range: None,
                content_length: Some(bytes.len() as u64),
                content_encoding: Some("identity".into()),
                content_type: content_type.map(str::to_string),
                reader: Box::new(Cursor::new(bytes.to_vec())),
            }
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cng-ghdl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_various_github_urls() {
        let rel = parse_github_url(
            "https://github.com/Liunian520/campus-network-guardian/releases/download/v0.8.0/setup.zip",
        )
        .unwrap();
        assert_eq!(rel.filename, "setup.zip");
        assert!(rel.allow_mirrors);
        assert!(!rel.is_repo);

        let blob =
            parse_github_url("github.com/Liunian520/campus-network-guardian/blob/main/README.md")
                .unwrap();
        assert_eq!(blob.download_url.host, "raw.githubusercontent.com");
        assert_eq!(
            blob.download_url.path,
            "/Liunian520/campus-network-guardian/main/README.md"
        );
        assert_eq!(blob.filename, "README.md");

        let repo =
            parse_github_url("https://github.com/Liunian520/campus-network-guardian.git").unwrap();
        assert!(repo.is_repo);
        assert_eq!(repo.filename, "campus-network-guardian-HEAD.zip");
        assert_eq!(
            repo.copy_url,
            "https://github.com/Liunian520/campus-network-guardian.git"
        );
        assert_eq!(
            repo.download_url.path,
            "/Liunian520/campus-network-guardian/archive/HEAD.zip"
        );

        let codeload = parse_github_url(
            "https://codeload.github.com/Liunian520/campus-network-guardian/zip/refs/heads/main",
        )
        .unwrap();
        assert_eq!(codeload.filename, "campus-network-guardian-main.zip");

        let signed = parse_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123?X-Amz-Signature=abc&response-content-disposition=attachment%3B%20filename%3Dapp-x64.zip",
        )
        .unwrap();
        assert!(!signed.allow_mirrors);
        assert_eq!(signed.filename, "app-x64.zip");
    }

    #[test]
    fn rejects_invalid_or_unsupported_urls() {
        for bad in [
            "",
            "http://github.com/a/b/archive/main.zip",
            "https://evil.com/github.com/a/b",
            "https://user:pass@github.com/a/b",
            "https://github.com/a/b/issues/1",
            "https://github.com/a/b/../c",
            "https://github.com/settings/tokens",
        ] {
            assert!(parse_github_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn generates_accelerated_commands_and_rejects_signed_links() {
        let (cmd, msg) = accelerated_command("https://github.com/foo/bar").unwrap();
        assert!(cmd.starts_with("git clone https://"));
        assert!(cmd.ends_with("/https://github.com/foo/bar.git"));
        assert!(msg.contains("git clone"));

        let (link, msg) =
            accelerated_command("https://raw.githubusercontent.com/foo/bar/main/test.txt").unwrap();
        assert!(link.starts_with("https://"));
        assert!(link.ends_with("/https://raw.githubusercontent.com/foo/bar/main/test.txt"));
        assert!(msg.contains("镜像加速链接"));

        assert!(accelerated_command(
            "https://release-assets.githubusercontent.com/123?X-Amz-Signature=secret"
        )
        .is_err());
    }

    #[test]
    fn sanitizes_and_deduplicates_filenames() {
        assert_eq!(sanitize_filename("a:b*c?.zip", "x.zip"), "a_b_c_.zip");
        assert_eq!(sanitize_filename("CON.txt", "x.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("...", "fallback.bin"), "fallback.bin");

        let dir = temp_dir("dedup");
        fs::write(dir.join("setup.zip"), b"1").unwrap();
        fs::write(dir.join("setup (1).zip"), b"2").unwrap();
        assert_eq!(unique_path(&dir, "setup.zip"), dir.join("setup (2).zip"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ranks_fastest_mirror_skips_html_and_assembles_multithread_ranges() {
        let payload: Vec<u8> = (0..(17 * 1024 * 1024))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let payload_ref = &payload;
        let transport = MockTransport(move |url: &Url, range: Option<(u64, u64)>, direct: bool| {
            match url.host.as_str() {
                // Broken mirror returns HTML challenge page
                "gh-proxy.com" => {
                    assert!(direct);
                    Ok(ok_response(
                        b"<html>captcha</html>",
                        None,
                        Some("text/html"),
                    ))
                }
                // Slow mirrors / direct GitHub
                "ghfast.top" | "cdn.gh-proxy.org" | "edgeone.gh-proxy.org" => {
                    assert!(direct);
                    thread::sleep(Duration::from_millis(30));
                    Ok(ok_response(
                        payload_ref,
                        range,
                        Some("application/octet-stream"),
                    ))
                }
                "github.com" => {
                    assert!(!direct);
                    thread::sleep(Duration::from_millis(30));
                    Ok(ok_response(
                        payload_ref,
                        range,
                        Some("application/octet-stream"),
                    ))
                }
                // Fast mirror
                "gh-proxy.org" => {
                    assert!(direct);
                    Ok(ok_response(
                        payload_ref,
                        range,
                        Some("application/octet-stream"),
                    ))
                }
                _ => Err(io::Error::other("unexpected host")),
            }
        });

        let parsed =
            parse_github_url("https://github.com/owner/repo/releases/download/v1.0/big.bin")
                .unwrap();
        let dir = temp_dir("multi");
        let cancel = AtomicBool::new(false);
        let saved = run_download(&parsed, &dir, &transport, 101, &cancel).unwrap();
        let actual = fs::read(&saved).unwrap();
        assert_eq!(actual.len(), payload.len());
        assert_eq!(actual, payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_single_stream_when_range_fails() {
        let payload = vec![42u8; 2 * 1024 * 1024];
        let payload_ref = &payload;
        let transport =
            MockTransport(move |_url: &Url, range: Option<(u64, u64)>, direct: bool| {
                assert!(!direct);
                // Probe succeeds with 206, then subsequent non-0 ranges fail -> triggers single-stream fallback
                if let Some((start, _)) = range {
                    if start > 0 {
                        return Err(io::Error::other("range segment rejected"));
                    }
                }
                Ok(ok_response(
                    payload_ref,
                    range,
                    Some("application/octet-stream"),
                ))
            });
        let parsed = parse_github_url(
            "https://release-assets.githubusercontent.com/123?response-content-disposition=attachment%3B%20filename%3Dasset.bin",
        )
        .unwrap();
        let dir = temp_dir("fallback");
        let cancel = AtomicBool::new(false);
        let saved = run_download(&parsed, &dir, &transport, 102, &cancel).unwrap();
        assert_eq!(fs::read(&saved).unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancellation_removes_part_file() {
        let payload = vec![7u8; 2 * 1024 * 1024];
        let payload_ref = &payload;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_in_transport = cancel.clone();
        let transport =
            MockTransport(move |_url: &Url, range: Option<(u64, u64)>, direct: bool| {
                assert!(!direct);
                if let Some((start, _)) = range {
                    if start > 0 {
                        cancel_in_transport.store(true, Ordering::Release);
                    }
                }
                Ok(ok_response(
                    payload_ref,
                    range,
                    Some("application/octet-stream"),
                ))
            });
        let parsed = parse_github_url(
            "https://release-assets.githubusercontent.com/999?response-content-disposition=attachment%3B%20filename%3Dcancel.bin",
        )
        .unwrap();
        let dir = temp_dir("cancel");
        let saved = run_download(&parsed, &dir, &transport, 103, &cancel);
        assert!(saved.is_none());
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert!(entries.is_empty(), "part file leaked: {entries:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mirror_routes_prefer_direct_while_official_uses_proxy_policy() {
        let saw_mirror_direct = Arc::new(AtomicBool::new(false));
        let saw_official_non_direct = Arc::new(AtomicBool::new(false));
        let mirror_flag = Arc::clone(&saw_mirror_direct);
        let official_flag = Arc::clone(&saw_official_non_direct);
        let payload = b"hello github".to_vec();
        let payload_ref = &payload;
        let transport = MockTransport(move |url: &Url, range: Option<(u64, u64)>, direct: bool| {
            if url.host == "github.com" {
                assert!(!direct);
                official_flag.store(true, Ordering::Release);
            } else {
                assert!(direct);
                mirror_flag.store(true, Ordering::Release);
            }
            Ok(ok_response(
                payload_ref,
                range,
                Some("application/octet-stream"),
            ))
        });

        let parsed =
            parse_github_url("https://github.com/owner/repo/releases/download/v1.0/tiny.bin")
                .unwrap();
        let candidates = build_candidates(&parsed);
        let ranked = probe_routes(
            &candidates,
            &parsed.filename,
            &transport,
            &AtomicBool::new(false),
        );
        assert!(!ranked.is_empty());
        assert!(saw_mirror_direct.load(Ordering::Acquire));
        assert!(saw_official_non_direct.load(Ordering::Acquire));
    }
}
