use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    WifiSettings,
    KnownNetworks,
    LocationSettings,
    NetworkSettings,
    ChooseAdapter,
    Credentials,
    Portal,
    CheckNow,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Self::WifiSettings => "打开 Wi-Fi 设置",
            Self::KnownNetworks => "管理已知网络",
            Self::LocationSettings => "打开位置权限",
            Self::NetworkSettings => "打开网络设置",
            Self::ChooseAdapter => "重新选择网卡",
            Self::Credentials => "打开认证设置",
            Self::Portal => "打开认证页面",
            Self::CheckNow => "立即检查",
        }
    }

    pub fn settings_uri(self) -> Option<&'static str> {
        match self {
            Self::WifiSettings => Some("ms-settings:network-wifi"),
            Self::KnownNetworks => Some("ms-settings:network-wifisettings"),
            Self::LocationSettings => Some("ms-settings:privacy-location"),
            Self::NetworkSettings => Some("ms-settings:network-status"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Notice {
    pub network: String,
    pub secondary: bool,
    pub reason: &'static str,
    pub action: Option<Action>,
    pub retry_at: Option<Instant>,
}

impl Notice {
    pub fn countdown(&self, now: Instant) -> Option<String> {
        self.retry_at.map(|at| {
            let remaining = at.saturating_duration_since(now);
            if remaining.is_zero() {
                return "等待自动重试".into();
            }
            let seconds = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() > 0));
            format!("{seconds} 秒后自动重试")
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Advice {
    pub reason: &'static str,
    pub action: Action,
    pub retry_at: Option<Instant>,
}

impl Advice {
    pub fn new(reason: &'static str, action: Action) -> Self {
        Self {
            reason,
            action,
            retry_at: None,
        }
    }

    pub fn with_retry(mut self, at: Option<Instant>) -> Self {
        self.retry_at = at;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn countdown_rounds_up_and_never_promises_an_elapsed_retry() {
        let now = Instant::now();
        let mut notice = Notice {
            network: "Wi-Fi".into(),
            secondary: false,
            reason: "认证门户不可达",
            action: Some(Action::CheckNow),
            retry_at: Some(now + Duration::from_millis(1_100)),
        };
        assert_eq!(notice.countdown(now).as_deref(), Some("2 秒后自动重试"));
        assert_eq!(
            notice
                .countdown(now + Duration::from_millis(101))
                .as_deref(),
            Some("1 秒后自动重试")
        );
        assert_eq!(
            notice.countdown(now + Duration::from_secs(3)).as_deref(),
            Some("等待自动重试")
        );
        notice.retry_at = None;
        assert_eq!(notice.countdown(now), None);
    }
}
