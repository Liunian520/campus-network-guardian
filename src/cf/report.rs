use super::routes::Route;
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Debug)]
pub(super) struct Baseline {
    pub ip: IpAddr,
    pub route: Route,
    pub elapsed: OnceLock<Option<Duration>>,
}

impl Baseline {
    pub fn new(ip: IpAddr, route: Route) -> Self {
        Self {
            ip,
            route,
            elapsed: OnceLock::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    Cloudflare,
    GitHub,
}

impl Target {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::GitHub => "GitHub",
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Choice {
    pub target: Target,
    pub ip: IpAddr,
    pub route: Route,
    pub cached: bool,
    pub candidates: usize,
    pub tcp: Duration,
    pub handshake: Duration,
    pub reference: Arc<Baseline>,
    pub first: Duration,
    pub observed: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FallbackKind {
    Connect,
    TlsBlocked,
    UpstreamFaster(Duration),
}

#[derive(Debug)]
pub(super) enum Outcome {
    Selected(Choice),
    Fallback(FallbackKind),
    Failed,
}

#[derive(Default)]
pub(super) struct Results {
    pub success: usize,
    pub cf_success: usize,
    pub gh_success: usize,
    pub fallback: usize,
    failed: usize,
    changed: usize,
    pub pending: usize,
    pub last: Option<Outcome>,
    pub last_selected: Option<Choice>,
    samples: VecDeque<(Duration, Arc<Baseline>)>,
}

// One attempt per recognized optimized connection, never per racing socket.
// Finalize on the first response, fallback, or an early exit from the tunnel.
pub(super) struct Attempt<'a>(Option<&'a Mutex<Results>>);
impl<'a> Attempt<'a> {
    pub fn new(results: &'a Mutex<Results>) -> Self {
        results.lock().unwrap().pending += 1;
        Self(Some(results))
    }
    pub fn finish(mut self, outcome: Outcome) {
        self.record(outcome);
    }
    pub fn cancel(mut self) {
        let Some(results) = self.0.take() else { return };
        let mut r = results.lock().unwrap();
        r.pending -= 1;
    }
    fn record(&mut self, outcome: Outcome) {
        let Some(results) = self.0.take() else { return };
        let mut r = results.lock().unwrap();
        r.pending -= 1;
        match &outcome {
            Outcome::Selected(c) => {
                r.success += 1;
                match c.target {
                    Target::Cloudflare => r.cf_success += 1,
                    Target::GitHub => r.gh_success += 1,
                }
                r.changed += usize::from(c.ip != c.reference.ip);
                if c.candidates > 1 {
                    if r.samples.len() >= 128 {
                        r.samples.pop_front();
                    }
                    r.samples.push_back((c.handshake, Arc::clone(&c.reference)));
                }
                r.last_selected = Some(c.clone());
            }
            Outcome::Fallback(_) => r.fallback += 1,
            Outcome::Failed => r.failed += 1,
        }
        r.last = Some(outcome);
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.record(Outcome::Failed);
    }
}

fn scope_text(cf_on: bool, gh_on: bool) -> &'static str {
    match (cf_on, gh_on) {
        (true, true) => "Cloudflare 与 GitHub",
        (true, false) => "Cloudflare",
        (false, true) => "GitHub",
        (false, false) => "已选目标",
    }
}

pub(super) fn off(replaced: bool, cf_on: bool, gh_on: bool) -> [String; 6] {
    [
        "已关闭".into(),
        "—".into(),
        if replaced {
            "系统代理已更改，请在切换完成后重新开启。".into()
        } else {
            format!(
                "开启后自动比较 {} 新连接的可用地址。",
                scope_text(cf_on, gh_on)
            )
        },
        "如何看优选效果".into(),
        "优化率表示同轮多线路竞速中，选中线路相比首选线路的平均握手提速比例。".into(),
        "最近一次结果会显示选中的出口、IP 和握手耗时变化。\r\n握手更快通常带来更低的网页打开延迟。"
            .into(),
    ]
}

fn ms(t: Duration) -> String {
    if t < Duration::from_millis(1) {
        "<1 ms".into()
    } else {
        format!("{} ms", t.as_millis())
    }
}
impl Choice {
    fn comparison(&self) -> (String, String) {
        let handshake = ms(self.handshake);
        if self.candidates == 1 {
            return (
                "本次仅尝试一个组合".into(),
                format!("握手耗时 {handshake}，没有其他线路可比较"),
            );
        }
        if self.ip == self.reference.ip && self.route == self.reference.route {
            return (
                "本次沿用首选线路".into(),
                format!("已尝试 {} 个组合，握手耗时 {handshake}", self.candidates),
            );
        }
        let baseline = match self.reference.elapsed.get() {
            None => {
                return (
                    "已切换线路".into(),
                    format!("选中线路握手 {handshake}，等待首选线路返回结果"),
                )
            }
            Some(None) => {
                return (
                    "首选线路未连通，已切换线路".into(),
                    format!("选中线路握手 {handshake}"),
                )
            }
            Some(Some(t)) => *t,
        };
        let delta = baseline.abs_diff(self.handshake);
        let title = if delta < Duration::from_millis(1) {
            "握手耗时相近".into()
        } else if baseline > self.handshake {
            let pct = (baseline.as_micros() - self.handshake.as_micros()) as f64 * 100.0
                / baseline.as_micros().max(1) as f64;
            format!(
                "本次握手提速 {pct:.1}%（节省 {} ms）",
                baseline.as_millis() - self.handshake.as_millis()
            )
        } else {
            format!(
                "本次握手多用 {} ms",
                self.handshake.as_millis() - baseline.as_millis()
            )
        };
        (
            title,
            format!("首选线路 {}   →   选中线路 {handshake}", ms(baseline)),
        )
    }
}

impl Results {
    pub fn completed(&self) -> usize {
        self.success + self.fallback + self.failed
    }

    pub fn improvement_rate(&self) -> String {
        let mut total_base_us: u128 = 0;
        let mut total_sel_us: u128 = 0;
        let mut compared = 0usize;
        let mut rescued = 0usize;
        for (tcp, baseline) in &self.samples {
            match baseline.elapsed.get() {
                Some(Some(base)) if base.as_micros() > 0 => {
                    total_base_us += base.as_micros();
                    total_sel_us += tcp.as_micros();
                    compared += 1;
                }
                Some(None) => rescued += 1,
                _ => {}
            }
        }
        if compared > 0 && total_base_us > 0 {
            let pct = (total_base_us as f64 - total_sel_us as f64) * 100.0 / total_base_us as f64;
            if pct >= 0.05 {
                format!("+{pct:.1}%")
            } else if pct <= -0.05 {
                format!("{pct:.1}%")
            } else {
                "0.0%".into()
            }
        } else if rescued > 0 {
            "已切线".into()
        } else {
            "—".into()
        }
    }

    pub fn display(&self, unresolved: usize, cf_on: bool, gh_on: bool) -> [String; 6] {
        let scope = scope_text(cf_on, gh_on);
        let done = self.completed();
        let rate = self.improvement_rate();
        let summary = if done == 0 {
            if self.pending > 0 {
                "正在比较候选地址，等待首次响应。".into()
            } else {
                format!("有新的 {scope} 连接后显示统计。")
            }
        } else {
            format!(
                "优选 {} 次（CF {} · GH {}） · 换 IP {} · 回退 {} · 失败 {}",
                self.success,
                self.cf_success,
                self.gh_success,
                self.changed,
                self.fallback,
                self.failed
            )
        };
        let active_choice = match &self.last {
            Some(Outcome::Selected(c)) => Some(c),
            Some(Outcome::Fallback(FallbackKind::TlsBlocked)) => self
                .last_selected
                .as_ref()
                .filter(|c| c.observed.elapsed().as_secs() < 300),
            _ => None,
        };
        let (state, title, body, detail) = if let Some(c) = active_choice {
            let (title, body) = c.comparison();
            let age = c.observed.elapsed().as_secs();
            let state = if age < 60 {
                "优选已生效"
            } else {
                "等待新连接"
            };
            let time = if age < 60 {
                format!("{age} 秒前")
            } else {
                format!("{} 分钟前", age / 60)
            };
            (
                state,
                title,
                body,
                format!(
                    "{}\r\n{}   ·   {} 个组合   ·   {}\r\nTCP {}   ·   首段响应 {}   ·   {time}",
                    if c.ip != c.reference.ip && c.ip.is_ipv4() && c.reference.ip.is_ipv4() {
                        format!("{}  ·  {}   →   {}", c.target.label(), c.reference.ip, c.ip)
                    } else {
                        format!("{}  ·  选中 IP  {}", c.target.label(), c.ip)
                    },
                    if c.route == c.reference.route {
                        c.route.label().to_string()
                    } else {
                        format!("{} → {}", c.reference.route.label(), c.route.label())
                    },
                    c.candidates,
                    if c.cached {
                        "参考近期优选"
                    } else {
                        "实时优选"
                    },
                    ms(c.tcp),
                    ms(c.first)
                ),
            )
        } else {
            match &self.last {
                Some(Outcome::Fallback(FallbackKind::UpstreamFaster(handshake))) => (
                    "智能择优中",
                    format!("原代理更快（握手 {}），已优先选用", ms(*handshake)),
                    "共存速度优先模式下，本次原代理比直连更快完成 TLS 握手，已自动选用原代理。"
                        .into(),
                    "未封禁该域名的直连候选，下次连接仍会同步竞速；如需节省代理流量，可取消勾选上方「共存速度优先」。"
                        .into(),
                ),
                Some(Outcome::Fallback(FallbackKind::TlsBlocked)) => (
                    "智能分流中",
                    "受阻域名已无缝转交原代理".into(),
                    "刚访问的域名在校园网直连存在 TLS 拦截或超时，已自动通过原代理完成连接。".into(),
                    "这类域名已记入临时豁免缓存；访问可直连的 Cloudflare / GitHub 站点时会自动启用直连优选。".into(),
                ),
                Some(Outcome::Fallback(FallbackKind::Connect)) => (
                    "已回退",
                    "最近一次使用原线路".into(),
                    "候选地址未能建立连接，已接回原线路。".into(),
                    "本次计入回退，不计入直连优化。新连接会重新尝试。".into(),
                ),
                Some(Outcome::Failed) => (
                    "优选未成功",
                    "最近一次优选未完成".into(),
                    "连接提前关闭、握手报错或未能建连。".into(),
                    "本次计入失败。新连接会重新尝试。".into(),
                ),
                None if unresolved > 0 => (
                    "等待优选",
                    "尚未确认线路".into(),
                    format!("有 {unresolved} 次解析未确认，已尝试原线路。"),
                    format!("这些连接未确认属于 {scope}，不计入优化率。"),
                ),
                _ => (
                    "等待优选",
                    "等待首次结果".into(),
                    format!("访问 {scope} 后，这里会显示最近一次结果。"),
                    format!("只统计已确认的 {scope} 新连接。已有连接不受影响。"),
                ),
            }
        };
        [state.into(), rate, summary, title, body, detail]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selected() -> Choice {
        Choice {
            target: Target::Cloudflare,
            ip: "104.16.123.96".parse().unwrap(),
            candidates: 2,
            route: Route::System,
            cached: false,
            tcp: Duration::from_millis(24),
            handshake: Duration::from_millis(48),
            first: Duration::from_millis(24),
            observed: Instant::now(),
            reference: Arc::new(Baseline::new(
                "104.16.124.96".parse().unwrap(),
                Route::System,
            )),
        }
    }
    #[test]
    fn pending_and_unrelated_requests_do_not_change_rate() {
        let results = Mutex::new(Results::default());
        let pending = Attempt::new(&results);
        assert_eq!(results.lock().unwrap().display(12, true, true)[1], "—");
        let c = selected();
        c.reference
            .elapsed
            .set(Some(Duration::from_millis(86)))
            .unwrap();
        Attempt::new(&results).finish(Outcome::Selected(c));
        assert_eq!(results.lock().unwrap().display(12, true, true)[1], "+44.2%");
        Attempt::new(&results).finish(Outcome::Fallback(FallbackKind::Connect));
        let report = results.lock().unwrap().display(12, true, true);
        assert_eq!(report[0], "已回退");
        assert_eq!(report[1], "+44.2%");
        assert!(report[2].contains("换 IP 1"));
        assert!(!report[5].contains("104.16."));
        drop(pending);
        let r = results.lock().unwrap();
        assert_eq!(r.completed(), 3);
        assert_eq!(r.display(0, true, true)[1], "+44.2%");
        assert_eq!(r.pending, 0);
    }

    #[test]
    fn upstream_faster_reports_smart_racing_without_error_wording() {
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Fallback(FallbackKind::UpstreamFaster(
            Duration::from_millis(64),
        )));
        let report = results.lock().unwrap().display(0, true, true);
        assert_eq!(report[0], "智能择优中");
        assert!(report[3].contains("原代理更快"));
        assert!(report[3].contains("64 ms"));
        assert!(!report[0].contains("回退"));
        assert!(!report[0].contains("失败"));
        assert!(report[5].contains("未封禁该域名的直连候选"));
    }

    #[test]
    fn tls_blocked_fallback_reports_smart_routing_and_preserves_recent_selection() {
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Fallback(FallbackKind::TlsBlocked));
        let report = results.lock().unwrap().display(0, true, true);
        assert_eq!(report[0], "智能分流中");
        assert!(report[3].contains("受阻域名"));
        assert!(report[5].contains("临时豁免缓存"));

        let c = selected();
        c.reference
            .elapsed
            .set(Some(Duration::from_millis(86)))
            .unwrap();
        Attempt::new(&results).finish(Outcome::Selected(c));
        Attempt::new(&results).finish(Outcome::Fallback(FallbackKind::TlsBlocked));
        let after = results.lock().unwrap().display(0, true, true);
        assert_eq!(after[0], "优选已生效");
        assert!(after[2].contains("回退 2"));
        assert!(after[5].contains("104.16.123.96"));
    }

    #[test]
    fn improvement_rate_reflects_speedup_mixed_slower_rescued_and_single_candidate() {
        let results = Mutex::new(Results::default());

        // Single candidate has no comparison baseline -> "—"
        let mut single = selected();
        single.candidates = 1;
        single
            .reference
            .elapsed
            .set(Some(Duration::from_millis(80)))
            .unwrap();
        Attempt::new(&results).finish(Outcome::Selected(single));
        assert_eq!(results.lock().unwrap().improvement_rate(), "—");

        // Rescued when baseline is unreachable -> "已切线"
        let rescued = selected();
        rescued.reference.elapsed.set(None).unwrap();
        Attempt::new(&results).finish(Outcome::Selected(rescued));
        assert_eq!(results.lock().unwrap().improvement_rate(), "已切线");

        // Mixed: 86ms->48ms (+38ms) and equal 50ms->50ms (0ms) => 38 / 136 = +27.9%
        let results2 = Mutex::new(Results::default());
        let saved = selected();
        saved
            .reference
            .elapsed
            .set(Some(Duration::from_millis(86)))
            .unwrap();
        Attempt::new(&results2).finish(Outcome::Selected(saved));
        let mut equal = selected();
        equal.handshake = Duration::from_millis(50);
        equal
            .reference
            .elapsed
            .set(Some(Duration::from_millis(50)))
            .unwrap();
        Attempt::new(&results2).finish(Outcome::Selected(equal));
        assert_eq!(results2.lock().unwrap().improvement_rate(), "+27.9%");

        // Slower: 40ms -> 50ms => -25.0%
        let results3 = Mutex::new(Results::default());
        let mut slower = selected();
        slower.handshake = Duration::from_millis(50);
        slower
            .reference
            .elapsed
            .set(Some(Duration::from_millis(40)))
            .unwrap();
        Attempt::new(&results3).finish(Outcome::Selected(slower));
        assert_eq!(results3.lock().unwrap().improvement_rate(), "-25.0%");
    }

    #[test]
    fn late_reference_is_paired_with_the_same_connection() {
        let c = selected();
        let baseline = c.reference.clone();
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Selected(c));
        let r = results.lock().unwrap();
        assert!(r.display(0, true, true)[4].contains("等待"));
        baseline
            .elapsed
            .set(Some(Duration::from_millis(86)))
            .unwrap();
        let report = r.display(0, true, true);
        assert!(report[3].contains("提速 44.2%（节省 38 ms）"));
        assert!(report[5].contains("Cloudflare  ·  104.16.124.96   →   104.16.123.96"));
        assert!(report[5].contains("TCP 24 ms"));
        assert!(report[5].contains("首段响应 24 ms"));
    }
    #[test]
    fn disclose_slower_and_unavailable_comparisons() {
        let mut slower = selected();
        slower
            .reference
            .elapsed
            .set(Some(Duration::from_millis(33)))
            .unwrap();
        assert!(slower.comparison().0.contains("多用 15 ms"));
        slower.ip = slower.reference.ip;
        assert!(slower.comparison().0.contains("沿用"));
        slower.candidates = 1;
        assert!(slower.comparison().0.contains("一个"));
        let failed = selected();
        failed.reference.elapsed.set(None).unwrap();
        assert!(failed.comparison().0.contains("未连通"));
        let near = selected();
        near.reference
            .elapsed
            .set(Some(Duration::from_micros(48500)))
            .unwrap();
        assert!(near.comparison().0.contains("相近"));
    }
    #[test]
    fn same_ip_on_another_exit_is_not_an_ip_change() {
        let mut choice = selected();
        choice.ip = choice.reference.ip;
        choice.route = Route::Physical {
            index: 2,
            source: std::net::Ipv4Addr::LOCALHOST,
            gateway: std::net::Ipv4Addr::LOCALHOST,
            wifi: true,
        };
        choice
            .reference
            .elapsed
            .set(Some(Duration::from_millis(80)))
            .unwrap();
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Selected(choice));
        let report = results.lock().unwrap().display(0, true, true);
        assert!(report[2].contains("换 IP 0"));
        assert!(report[3].contains("提速 40.0%（节省 32 ms）"));
        assert!(report[5].contains("系统线路 → Wi-Fi"));
    }

    #[test]
    fn github_target_counts_and_displays_target_label() {
        let mut choice = selected();
        choice.target = Target::GitHub;
        choice.ip = "20.247.166.64".parse().unwrap();
        choice.reference = Arc::new(Baseline::new(
            "20.205.243.166".parse().unwrap(),
            Route::System,
        ));
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Selected(choice));
        let r = results.lock().unwrap();
        assert_eq!((r.cf_success, r.gh_success), (0, 1));
        let report = r.display(0, true, true);
        assert!(report[2].contains("CF 0 · GH 1"));
        assert!(report[5].contains("GitHub  ·  20.205.243.166   →   20.247.166.64"));
    }

    #[test]
    fn cancel_clears_pending_without_recording_failure() {
        let results = Mutex::new(Results::default());
        let speculative = Attempt::new(&results);
        assert_eq!(results.lock().unwrap().pending, 1);
        speculative.cancel();
        let r = results.lock().unwrap();
        assert_eq!(r.pending, 0);
        assert_eq!(r.completed(), 0);
        assert_eq!(r.display(0, true, true)[1], "—");
    }

    #[test]
    fn negative_improvement_still_formats_cleanly() {
        let mut choice = selected();
        choice.handshake = Duration::from_millis(999);
        choice
            .reference
            .elapsed
            .set(Some(Duration::from_millis(998)))
            .unwrap();
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Selected(choice));
        assert_eq!(results.lock().unwrap().display(0, true, true)[1], "-0.1%");
    }
}
