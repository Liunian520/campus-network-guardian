use super::routes::Route;
use std::{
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

#[derive(Debug)]
pub(super) struct Choice {
    pub ip: IpAddr,
    pub route: Route,
    pub cached: bool,
    pub candidates: usize,
    pub tcp: Duration,
    pub reference: Arc<Baseline>,
    pub first: Duration,
    pub observed: Instant,
}

#[derive(Debug)]
pub(super) enum Outcome {
    Selected(Choice),
    Fallback,
    Failed,
}

#[derive(Default)]
pub(super) struct Results {
    pub success: usize,
    pub fallback: usize,
    failed: usize,
    changed: usize,
    pending: usize,
    pub last: Option<Outcome>,
}

// One attempt per recognized Cloudflare connection, never per racing socket.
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
    fn record(&mut self, outcome: Outcome) {
        let Some(results) = self.0.take() else { return };
        let mut r = results.lock().unwrap();
        r.pending -= 1;
        match &outcome {
            Outcome::Selected(c) => {
                r.success += 1;
                r.changed += usize::from(c.ip != c.reference.ip);
            }
            Outcome::Fallback => r.fallback += 1,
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

pub(super) fn off(replaced: bool) -> [String; 6] {
    [
        "已关闭".into(),
        "—".into(),
        if replaced {
            "系统代理已更改，请在切换完成后重新开启。"
        } else {
            "开启后自动比较 Cloudflare 新连接的可用地址。"
        }
        .into(),
        "如何看优选效果".into(),
        "优选成功率表示已完成的优选中，收到响应的比例。".into(),
        "最近一次结果会显示选中的出口、IP 和建连耗时变化。\r\n建连更快不代表下载速度同比提升。"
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
        let tcp = ms(self.tcp);
        if self.candidates == 1 {
            return (
                "本次仅尝试一个组合".into(),
                format!("TCP 建连 {tcp}，没有其他线路可比较"),
            );
        }
        if self.ip == self.reference.ip && self.route == self.reference.route {
            return (
                "本次沿用首选线路".into(),
                format!("已尝试 {} 个组合，建连耗时 {tcp}", self.candidates),
            );
        }
        let baseline = match self.reference.elapsed.get() {
            None => {
                return (
                    "已切换线路".into(),
                    format!("选中线路建连 {tcp}，等待首选线路返回结果"),
                )
            }
            Some(None) => {
                return (
                    "首选线路未连通，已切换线路".into(),
                    format!("选中线路建连 {tcp}"),
                )
            }
            Some(Some(t)) => *t,
        };
        let delta = baseline.abs_diff(self.tcp);
        let title = if delta < Duration::from_millis(1) {
            "建连耗时相近".into()
        } else if baseline > self.tcp {
            format!(
                "本次建连节省 {} ms",
                baseline.as_millis() - self.tcp.as_millis()
            )
        } else {
            format!(
                "本次建连多用 {} ms",
                self.tcp.as_millis() - baseline.as_millis()
            )
        };
        (
            title,
            format!("首选线路 {}   →   选中线路 {tcp}", ms(baseline)),
        )
    }
}

impl Results {
    pub fn completed(&self) -> usize {
        self.success + self.fallback + self.failed
    }
    pub fn display(&self, unresolved: usize) -> [String; 6] {
        let done = self.completed();
        let rate = if done == 0 {
            "—".into()
        } else if done == self.success {
            "100%".into()
        } else if self.success == 0 {
            "0%".into()
        } else {
            let percent = 100.0 * self.success as f64 / done as f64;
            if percent >= 99.95 {
                ">99.9%".into()
            } else if percent < 0.05 {
                "<0.1%".into()
            } else {
                format!("{percent:.1}%")
            }
        };
        let summary = if done == 0 {
            if self.pending > 0 {
                "正在比较候选地址，等待首次响应。".into()
            } else {
                "有新的 Cloudflare 连接后显示统计。".into()
            }
        } else {
            format!(
                "成功 {}/{done} 次   ·   更换 IP {} 次   ·   回退 {} 次   ·   失败 {} 次",
                self.success, self.changed, self.fallback, self.failed
            )
        };
        let (state, title, body, detail) = match &self.last {
            Some(Outcome::Selected(c)) => {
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
                        "{}\r\n{}   ·   {} 个组合   ·   {}\r\n首段响应 {}   ·   {time}",
                        if c.ip != c.reference.ip && c.ip.is_ipv4() && c.reference.ip.is_ipv4() {
                            format!("{}   →   {}", c.reference.ip, c.ip)
                        } else {
                            format!("选中 IP  {}", c.ip)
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
                        ms(c.first)
                    ),
                )
            }
            Some(Outcome::Fallback) => (
                "已回退",
                "最近一次使用原线路".into(),
                "候选地址未能建立连接，已接回原线路。".into(),
                "本次计入回退，不计为优选成功。新连接会重新尝试。".into(),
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
                "这些连接未确认属于 Cloudflare，不计入成功率。".into(),
            ),
            None => (
                "等待优选",
                "等待首次结果".into(),
                "访问使用 Cloudflare 的网站后，这里会显示最近一次结果。".into(),
                "只统计已确认的 Cloudflare 新连接。已有连接不受影响。".into(),
            ),
        };
        [state.into(), rate, summary, title, body, detail]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selected() -> Choice {
        Choice {
            ip: "104.16.123.96".parse().unwrap(),
            candidates: 2,
            route: Route::System,
            cached: false,
            tcp: Duration::from_millis(48),
            first: Duration::from_millis(146),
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
        assert_eq!(results.lock().unwrap().display(12)[1], "—");
        Attempt::new(&results).finish(Outcome::Selected(selected()));
        assert_eq!(results.lock().unwrap().display(12)[1], "100%");
        Attempt::new(&results).finish(Outcome::Fallback);
        let report = results.lock().unwrap().display(12);
        assert_eq!(report[0], "已回退");
        assert_eq!(report[1], "50.0%");
        assert!(report[2].contains("更换 IP 1 次"));
        assert!(!report[5].contains("104.16."));
        drop(pending);
        let r = results.lock().unwrap();
        assert_eq!(r.completed(), 3);
        assert_eq!(r.display(0)[1], "33.3%");
        assert_eq!(r.pending, 0);
    }
    #[test]
    fn late_reference_is_paired_with_the_same_connection() {
        let c = selected();
        let baseline = c.reference.clone();
        let results = Mutex::new(Results::default());
        Attempt::new(&results).finish(Outcome::Selected(c));
        let r = results.lock().unwrap();
        assert!(r.display(0)[4].contains("等待"));
        baseline
            .elapsed
            .set(Some(Duration::from_millis(86)))
            .unwrap();
        let report = r.display(0);
        assert!(report[3].contains("节省 38 ms"));
        assert!(report[5].contains("104.16.124.96   →   104.16.123.96"));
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
        let report = results.lock().unwrap().display(0);
        assert!(report[2].contains("更换 IP 0 次"));
        assert!(report[3].contains("节省 32 ms"));
        assert!(report[5].contains("系统线路 → Wi-Fi"));
    }

    #[test]
    fn a_rounded_rate_does_not_hide_a_failure() {
        let r = Results {
            success: 9999,
            failed: 1,
            ..Results::default()
        };
        assert_eq!(r.display(0)[1], ">99.9%");
    }
}
