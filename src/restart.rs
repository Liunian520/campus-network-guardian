use std::sync::atomic::{AtomicBool, Ordering};

static RESTART_CLAIMED: AtomicBool = AtomicBool::new(false);

pub(crate) fn reserve() -> Option<RestartLease<'static>> {
    RestartLease::acquire(&RESTART_CLAIMED)
}

pub(crate) struct RestartLease<'a>(Option<&'a AtomicBool>);

impl<'a> RestartLease<'a> {
    fn acquire(state: &'a AtomicBool) -> Option<Self> {
        state
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self(Some(state)))
    }

    pub fn keep_until_exit(mut self) {
        self.0 = None;
    }
}

impl Drop for RestartLease<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.0 {
            state.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releasing_unsuccessful_handoff_allows_the_other_request() {
        let state = AtomicBool::new(false);
        let first = RestartLease::acquire(&state).unwrap();
        assert!(RestartLease::acquire(&state).is_none());
        drop(first);
        assert!(RestartLease::acquire(&state).is_some());
    }

    #[test]
    fn accepted_restart_reserves_the_process_until_exit() {
        let state = AtomicBool::new(false);
        RestartLease::acquire(&state).unwrap().keep_until_exit();
        assert!(RestartLease::acquire(&state).is_none());
    }
}
