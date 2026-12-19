use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
    time::Instant,
};

use super::config::{AdminAuthError, AdminLoginRateLimitConfig};

#[derive(Default)]
struct History {
    ordered: VecDeque<(Instant, IpAddr)>,
    per_ip: HashMap<IpAddr, usize>,
}

pub(super) struct LoginRateLimiter {
    config: AdminLoginRateLimitConfig,
    history: Mutex<History>,
}

impl LoginRateLimiter {
    pub(super) fn new(config: AdminLoginRateLimitConfig) -> Self {
        Self {
            config,
            history: Mutex::default(),
        }
    }

    pub(super) fn admit(&self, ip: IpAddr) -> Result<(), AdminAuthError> {
        self.admit_using(ip, Instant::now)
    }

    #[cfg(test)]
    pub(super) fn poison_for_test(&self) {
        let result = std::panic::catch_unwind(|| {
            let _guard = self.history.lock().unwrap();
            panic!("synthetic rate limiter failure");
        });
        assert!(result.is_err());
    }

    pub(super) fn admit_using(
        &self,
        ip: IpAddr,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(), AdminAuthError> {
        let ip = ip.to_canonical();
        let mut history = self
            .history
            .lock()
            .map_err(|_| AdminAuthError::Unavailable)?;
        // Sample inside the lock so concurrent admissions keep the time queue ordered.
        let now = clock();
        while let Some(&(at, expired_ip)) = history.ordered.front() {
            if now.saturating_duration_since(at) < self.config.window {
                break;
            }
            history.ordered.pop_front();
            if let Some(count) = history.per_ip.get_mut(&expired_ip) {
                *count -= 1;
                if *count == 0 {
                    history.per_ip.remove(&expired_ip);
                }
            }
        }

        let count = history.per_ip.entry(ip).or_default();
        if *count >= self.config.max_attempts {
            return Err(AdminAuthError::RateLimited);
        }
        *count += 1;
        history.ordered.push_back((now, ip));
        Ok(())
    }
}

impl sfo_account::LoginRateLimiter for LoginRateLimiter {
    fn allow(&self, key: &str) -> bool {
        key.parse::<IpAddr>()
            .is_ok_and(|source| self.admit(source).is_ok())
    }
}
