use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

/// What the active health checks (`crate::upstream::health`) last concluded
/// about a target. Kept beside the breaker's own state rather than folded
/// into it: the breaker learns from live traffic and recovers by letting a
/// probe request through, while a health-check verdict only changes when the
/// checker says so — a target marked down stays out of rotation however long
/// the breaker's recovery timeout is, and comes back the moment its health
/// path answers again.
const HEALTH_UNKNOWN: u8 = 0;
const HEALTH_UP: u8 = 1;
const HEALTH_DOWN: u8 = 2;

/// A target's health as the active checks see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Not checked (no health check covers it), or not yet probed.
    Unknown,
    Up,
    Down,
}

impl Health {
    fn from_u8(v: u8) -> Self {
        match v {
            HEALTH_UP => Health::Up,
            HEALTH_DOWN => Health::Down,
            _ => Health::Unknown,
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Health::Unknown => HEALTH_UNKNOWN,
            Health::Up => HEALTH_UP,
            Health::Down => HEALTH_DOWN,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub recovery_timeout: Duration,
    pub success_threshold: u32,
    pub failure_status_codes: Vec<u16>,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            recovery_timeout: Duration::from_secs(30),
            success_threshold: 2,
            failure_status_codes: vec![502, 503, 504],
        }
    }
}

impl CircuitBreakerConfig {
    pub fn from_toml(toml: Option<&crate::config::CircuitBreakerTomlConfig>) -> Self {
        match toml {
            Some(t) => Self {
                failure_threshold: t.failure_threshold.unwrap_or(5),
                recovery_timeout: Duration::from_secs(t.recovery_timeout_secs.unwrap_or(30)),
                success_threshold: t.success_threshold.unwrap_or(2),
                failure_status_codes: t
                    .failure_status_codes
                    .clone()
                    .unwrap_or_else(|| vec![502, 503, 504]),
            },
            None => Self::default(),
        }
    }
}

struct TargetState {
    state: AtomicU8,
    consecutive_failures: AtomicU32,
    consecutive_successes: AtomicU32,
    /// Nanos since `epoch_start` when the breaker was opened
    opened_at_nanos: AtomicU64,
    /// In half-open state, only one probe request is allowed through
    probe_permit: AtomicBool,
    /// `HEALTH_*`: the active health checks' verdict.
    health: AtomicU8,
}

impl TargetState {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_CLOSED),
            consecutive_failures: AtomicU32::new(0),
            consecutive_successes: AtomicU32::new(0),
            opened_at_nanos: AtomicU64::new(0),
            probe_permit: AtomicBool::new(false),
            health: AtomicU8::new(HEALTH_UNKNOWN),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CircuitBreakerInfo {
    pub state: String,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    /// `"up"` or `"down"` for a target an active health check covers; absent
    /// otherwise (and until its first probe), so the shape is unchanged for
    /// everything else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
}

pub struct CircuitBreaker {
    /// `parking_lot` rather than `std`: this read lock is taken on every
    /// proxied request (availability check, then the outcome), and the
    /// uncontended parking_lot read path is a single atomic with no poisoning
    /// bookkeeping.
    targets: RwLock<HashMap<String, Arc<TargetState>>>,
    config: CircuitBreakerConfig,
    epoch_start: Instant,
}

pub type SharedCircuitBreaker = Arc<CircuitBreaker>;

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            targets: RwLock::new(HashMap::new()),
            config,
            epoch_start: Instant::now(),
        }
    }

    /// Pre-register targets so the first request does not take the write lock
    /// on a cold map under load (e.g. after startup or config reload).
    pub fn prewarm(&self, target_urls: impl IntoIterator<Item = impl AsRef<str>>) {
        let mut targets = self.targets.write();
        for url in target_urls {
            targets
                .entry(url.as_ref().to_string())
                .or_insert_with(|| Arc::new(TargetState::new()));
        }
    }

    fn get_or_create(&self, target_url: &str) -> Arc<TargetState> {
        // Fast path: read lock
        {
            let targets = self.targets.read();
            if let Some(state) = targets.get(target_url) {
                return state.clone();
            }
        }
        // Slow path: write lock for new target
        let mut targets = self.targets.write();
        targets
            .entry(target_url.to_string())
            .or_insert_with(|| Arc::new(TargetState::new()))
            .clone()
    }

    fn now_nanos(&self) -> u64 {
        self.epoch_start.elapsed().as_nanos() as u64
    }

    /// Check if a target is available to receive traffic.
    /// In Closed state: always available.
    /// In Open state: available only if recovery_timeout has elapsed (transitions to HalfOpen).
    /// In HalfOpen state: available only if the probe permit can be claimed.
    ///
    /// A target the active health checks marked down is unavailable whatever
    /// the breaker says — checked first, so it never claims a half-open probe
    /// permit it will not use.
    pub fn is_available(&self, target_url: &str) -> bool {
        let state = self.get_or_create(target_url);
        if state.health.load(Ordering::Relaxed) == HEALTH_DOWN {
            return false;
        }
        let current = state.state.load(Ordering::Acquire);

        match current {
            STATE_CLOSED => true,
            STATE_OPEN => {
                let opened_at = state.opened_at_nanos.load(Ordering::Acquire);
                let elapsed_nanos = self.now_nanos().saturating_sub(opened_at);
                if elapsed_nanos >= self.config.recovery_timeout.as_nanos() as u64 {
                    // Try to transition Open -> HalfOpen
                    if state
                        .state
                        .compare_exchange(
                            STATE_OPEN,
                            STATE_HALF_OPEN,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        state.consecutive_successes.store(0, Ordering::Release);
                        state.probe_permit.store(true, Ordering::Release);
                        // Claim the probe permit we just set
                        state
                            .probe_permit
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    } else {
                        // Another thread already transitioned; try to claim probe
                        state
                            .probe_permit
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    }
                } else {
                    false
                }
            }
            STATE_HALF_OPEN => {
                // Only one probe at a time
                state
                    .probe_permit
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            }
            _ => false,
        }
    }

    pub fn record_success(&self, target_url: &str) {
        let state = self.get_or_create(target_url);
        let current = state.state.load(Ordering::Acquire);

        match current {
            STATE_CLOSED => {
                // The common case — a healthy backend answering — leaves the
                // counter at 0 already. Skip the store so concurrent requests
                // to the same backend don't bounce its cache line between
                // cores on every response.
                if state.consecutive_failures.load(Ordering::Relaxed) != 0 {
                    state.consecutive_failures.store(0, Ordering::Release);
                }
            }
            STATE_HALF_OPEN => {
                let successes = state.consecutive_successes.fetch_add(1, Ordering::AcqRel) + 1;
                if successes >= self.config.success_threshold {
                    // HalfOpen -> Closed
                    if state
                        .state
                        .compare_exchange(
                            STATE_HALF_OPEN,
                            STATE_CLOSED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        state.consecutive_failures.store(0, Ordering::Release);
                        state.consecutive_successes.store(0, Ordering::Release);
                        tracing::info!("Circuit breaker CLOSED for {} (recovered)", target_url);
                    }
                } else {
                    // Allow next probe
                    state.probe_permit.store(true, Ordering::Release);
                }
            }
            _ => {}
        }
    }

    pub fn record_failure(&self, target_url: &str) {
        let state = self.get_or_create(target_url);
        let current = state.state.load(Ordering::Acquire);

        match current {
            STATE_CLOSED => {
                state.consecutive_successes.store(0, Ordering::Release);
                let failures = state.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
                if failures >= self.config.failure_threshold {
                    // Closed -> Open
                    if state
                        .state
                        .compare_exchange(
                            STATE_CLOSED,
                            STATE_OPEN,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        state
                            .opened_at_nanos
                            .store(self.now_nanos(), Ordering::Release);
                        tracing::warn!(
                            "Circuit breaker OPEN for {} ({} consecutive failures)",
                            target_url,
                            failures
                        );
                    }
                }
            }
            STATE_HALF_OPEN
                if state
                    .state
                    .compare_exchange(
                        STATE_HALF_OPEN,
                        STATE_OPEN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok() =>
            {
                // Probe failed, go back to Open
                state
                    .opened_at_nanos
                    .store(self.now_nanos(), Ordering::Release);
                state.consecutive_successes.store(0, Ordering::Release);
                tracing::warn!(
                    "Circuit breaker re-OPENED for {} (probe failed)",
                    target_url
                );
            }
            _ => {}
        }
    }

    /// The active health checks' verdict on `target_url`.
    pub fn health(&self, target_url: &str) -> Health {
        let targets = self.targets.read();
        targets.get(target_url).map_or(Health::Unknown, |s| {
            Health::from_u8(s.health.load(Ordering::Relaxed))
        })
    }

    /// Record a health-check verdict; returns the previous one. `Unknown`
    /// forgets it — for a target no check covers any more, which must not
    /// stay down because a check that no longer exists once said so.
    pub fn set_health(&self, target_url: &str, health: Health) -> Health {
        let state = self.get_or_create(target_url);
        Health::from_u8(state.health.swap(health.as_u8(), Ordering::Relaxed))
    }

    pub fn is_failure_status(&self, status: u16) -> bool {
        self.config.failure_status_codes.contains(&status)
    }

    pub fn get_states(&self) -> HashMap<String, CircuitBreakerInfo> {
        let targets = self.targets.read();
        targets
            .iter()
            .map(|(url, state)| {
                let s = state.state.load(Ordering::Acquire);
                let state_str = match s {
                    STATE_CLOSED => "closed",
                    STATE_OPEN => "open",
                    STATE_HALF_OPEN => "half_open",
                    _ => "unknown",
                };
                (
                    url.clone(),
                    CircuitBreakerInfo {
                        state: state_str.to_string(),
                        consecutive_failures: state.consecutive_failures.load(Ordering::Relaxed),
                        consecutive_successes: state.consecutive_successes.load(Ordering::Relaxed),
                        health: match Health::from_u8(state.health.load(Ordering::Relaxed)) {
                            Health::Unknown => None,
                            Health::Up => Some("up".to_string()),
                            Health::Down => Some("down".to_string()),
                        },
                    },
                )
            })
            .collect()
    }

    /// Reset every breaker to closed. Health-check verdicts are left alone:
    /// they are the checker's to change, and it re-asserts them on its next
    /// probe anyway.
    pub fn reset(&self) {
        let targets = self.targets.read();
        for (url, state) in targets.iter() {
            state.state.store(STATE_CLOSED, Ordering::Release);
            state.consecutive_failures.store(0, Ordering::Release);
            state.consecutive_successes.store(0, Ordering::Release);
            state.probe_permit.store(false, Ordering::Release);
            tracing::info!("Circuit breaker reset for {}", url);
        }
    }

    /// Reset circuit breaker state for a specific target URL.
    pub fn reset_target(&self, target_url: &str) {
        let targets = self.targets.read();
        if let Some(state) = targets.get(target_url) {
            let prev = state.state.load(Ordering::Acquire);
            if prev != STATE_CLOSED {
                state.state.store(STATE_CLOSED, Ordering::Release);
                state.consecutive_failures.store(0, Ordering::Release);
                state.consecutive_successes.store(0, Ordering::Release);
                state.probe_permit.store(false, Ordering::Release);
                tracing::info!(
                    "Circuit breaker reset for {} (was {:?})",
                    target_url,
                    match prev {
                        STATE_OPEN => "open",
                        STATE_HALF_OPEN => "half_open",
                        _ => "unknown",
                    }
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            failure_threshold: 3,
            recovery_timeout: Duration::from_millis(50),
            success_threshold: 2,
            failure_status_codes: vec![502, 503, 504],
        }
    }

    #[test]
    fn test_new_target_is_closed_and_available() {
        let cb = CircuitBreaker::new(test_config());
        assert!(cb.is_available("http://backend:8080"));
    }

    #[test]
    fn test_closed_to_open_after_threshold_failures() {
        let cb = CircuitBreaker::new(test_config());
        let url = "http://backend:8080";

        cb.record_failure(url);
        assert!(cb.is_available(url));
        cb.record_failure(url);
        assert!(cb.is_available(url));
        cb.record_failure(url); // 3rd failure = threshold

        // Should now be open
        assert!(!cb.is_available(url));
    }

    #[test]
    fn test_success_resets_failure_count() {
        let cb = CircuitBreaker::new(test_config());
        let url = "http://backend:8080";

        cb.record_failure(url);
        cb.record_failure(url);
        cb.record_success(url); // resets
        cb.record_failure(url);
        cb.record_failure(url);

        // Should still be closed (only 2 consecutive failures)
        assert!(cb.is_available(url));
    }

    #[test]
    fn test_open_to_half_open_after_timeout() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            success_threshold: 1,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";

        cb.record_failure(url); // trips breaker
        assert!(!cb.is_available(url));

        std::thread::sleep(Duration::from_millis(20));

        // Should transition to half-open and allow one probe
        assert!(cb.is_available(url));
        // Second request should be blocked (probe permit consumed)
        assert!(!cb.is_available(url));
    }

    #[test]
    fn test_half_open_to_closed_after_success_threshold() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            success_threshold: 2,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";

        cb.record_failure(url);
        std::thread::sleep(Duration::from_millis(20));

        // First probe
        assert!(cb.is_available(url));
        cb.record_success(url); // 1st success, issues new probe permit

        // Second probe
        assert!(cb.is_available(url));
        cb.record_success(url); // 2nd success = threshold, transitions to closed

        // Should be fully closed now
        assert!(cb.is_available(url));
        assert!(cb.is_available(url)); // unlimited access
    }

    #[test]
    fn test_half_open_to_open_on_failure() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            success_threshold: 2,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";

        cb.record_failure(url);
        std::thread::sleep(Duration::from_millis(20));

        assert!(cb.is_available(url)); // probe
        cb.record_failure(url); // probe failed

        // Should be back to open
        assert!(!cb.is_available(url));
    }

    #[test]
    fn test_failure_status_codes() {
        let cb = CircuitBreaker::new(test_config());
        assert!(cb.is_failure_status(502));
        assert!(cb.is_failure_status(503));
        assert!(cb.is_failure_status(504));
        assert!(!cb.is_failure_status(200));
        assert!(!cb.is_failure_status(404));
        assert!(!cb.is_failure_status(500));
    }

    #[test]
    fn test_get_states() {
        let cb = CircuitBreaker::new(test_config());
        let url = "http://backend:8080";

        cb.record_failure(url);
        let states = cb.get_states();
        let info = states.get(url).unwrap();
        assert_eq!(info.state, "closed");
        assert_eq!(info.consecutive_failures, 1);
    }

    #[test]
    fn test_reset() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_secs(300),
            success_threshold: 1,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";

        cb.record_failure(url);
        assert!(!cb.is_available(url)); // open

        cb.reset();
        assert!(cb.is_available(url)); // closed again
    }

    #[test]
    fn health_down_makes_a_closed_target_unavailable() {
        let cb = CircuitBreaker::new(test_config());
        let url = "http://backend:8080";
        assert_eq!(cb.health(url), Health::Unknown);
        assert_eq!(cb.set_health(url, Health::Down), Health::Unknown);
        assert!(!cb.is_available(url));
        // The breaker itself is still closed: only the health verdict says no.
        assert_eq!(cb.get_states()[url].state, "closed");
        assert_eq!(cb.get_states()[url].health.as_deref(), Some("down"));
        cb.set_health(url, Health::Up);
        assert!(cb.is_available(url));
        assert_eq!(cb.get_states()[url].health.as_deref(), Some("up"));
        // Forgetting the verdict hides the field again.
        cb.set_health(url, Health::Unknown);
        assert!(cb.get_states()[url].health.is_none());
    }

    #[test]
    fn health_down_does_not_consume_the_half_open_probe() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            success_threshold: 1,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";
        cb.record_failure(url);
        std::thread::sleep(Duration::from_millis(20));
        cb.set_health(url, Health::Down);
        assert!(!cb.is_available(url));
        cb.set_health(url, Health::Up);
        // The probe permit is still there for the first real request.
        assert!(cb.is_available(url));
    }

    #[test]
    fn reset_keeps_health_verdicts() {
        let cb = CircuitBreaker::new(test_config());
        let url = "http://backend:8080";
        cb.set_health(url, Health::Down);
        cb.reset();
        assert!(!cb.is_available(url));
    }

    #[test]
    fn test_multiple_targets_independent() {
        let cb = CircuitBreaker::new(test_config());
        let url1 = "http://backend1:8080";
        let url2 = "http://backend2:8080";

        cb.record_failure(url1);
        cb.record_failure(url1);
        cb.record_failure(url1); // trips url1

        assert!(!cb.is_available(url1));
        assert!(cb.is_available(url2)); // url2 unaffected
    }

    /// Prewarmed targets are listed before any request, closed and with no
    /// failures; prewarming again keeps the state a target has reached.
    #[test]
    fn prewarm_registers_targets_without_touching_their_state() {
        let cb = CircuitBreaker::new(test_config());
        cb.prewarm(["http://a:1", "http://b:2"]);
        let states = cb.get_states();
        assert_eq!(states.len(), 2);
        assert_eq!(states["http://a:1"].state, "closed");
        assert_eq!(states["http://a:1"].consecutive_failures, 0);

        for _ in 0..3 {
            cb.record_failure("http://a:1");
        }
        cb.prewarm(["http://a:1"]);
        assert_eq!(cb.get_states()["http://a:1"].state, "open");
    }

    /// `get_states` reports a breaker waiting on its probe as `half_open`,
    /// and a health-check verdict alongside.
    #[test]
    fn states_report_half_open_and_health() {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            success_threshold: 2,
            failure_status_codes: vec![502],
        };
        let cb = CircuitBreaker::new(config);
        let url = "http://backend:8080";
        cb.record_failure(url);
        std::thread::sleep(Duration::from_millis(20));
        assert!(cb.is_available(url)); // takes the probe: half-open
        cb.set_health(url, Health::Down);
        let info = &cb.get_states()[url];
        assert_eq!(info.state, "half_open");
        assert_eq!(info.health.as_deref(), Some("down"));

        cb.set_health(url, Health::Up);
        assert_eq!(cb.get_states()[url].health.as_deref(), Some("up"));
    }

    /// `reset_target` closes one open breaker and leaves the others, and is
    /// a no-op for a closed or unknown target.
    #[test]
    fn reset_target_closes_only_that_target() {
        let cb = CircuitBreaker::new(test_config());
        for url in ["http://a:1", "http://b:2"] {
            for _ in 0..3 {
                cb.record_failure(url);
            }
            assert!(!cb.is_available(url));
        }
        cb.reset_target("http://a:1");
        assert!(cb.is_available("http://a:1"));
        assert_eq!(cb.get_states()["http://a:1"].consecutive_failures, 0);
        assert!(!cb.is_available("http://b:2"));

        cb.reset_target("http://a:1"); // already closed
        cb.reset_target("http://nowhere:9");
        assert!(cb.is_available("http://a:1"));
        assert!(!cb.get_states().contains_key("http://nowhere:9"));
    }

    /// `reset` closes every breaker but leaves health verdicts alone: a
    /// target its check found down stays unavailable.
    #[test]
    fn reset_closes_everything_and_keeps_health() {
        let cb = CircuitBreaker::new(test_config());
        for _ in 0..3 {
            cb.record_failure("http://a:1");
        }
        cb.set_health("http://a:1", Health::Down);
        cb.reset();
        let info = &cb.get_states()["http://a:1"];
        assert_eq!(info.state, "closed");
        assert_eq!(info.consecutive_failures, 0);
        // Still down by its health check, which outranks a closed breaker.
        assert_eq!(cb.health("http://a:1"), Health::Down);
        assert!(!cb.is_available("http://a:1"));
        cb.set_health("http://a:1", Health::Up);
        assert!(cb.is_available("http://a:1"));
    }
}
