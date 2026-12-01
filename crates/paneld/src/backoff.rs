//! Retry gate for certificate orders.
//!
//! A failed ACME validation is usually a DNS or port-80 problem that does not
//! fix itself within the renewal tick, and Let's Encrypt counts failed
//! validations per account and hostname (five per hour) as well as duplicate
//! certificates per week. Retrying every six hours would therefore turn a
//! typo into a lockout. The gate keeps a per-site deadline that doubles after
//! every failure, so the panel keeps trying without hammering the CA.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Hours to wait after the 1st, 2nd, 3rd … failure; the last one repeats.
///
/// The renewal tick is six hours, so the first retry skips one tick, the
/// second two, and a persistently broken site is retried once every three
/// days instead of four times a day.
const RETRY_STEPS_HOURS: [u64; 4] = [12, 24, 48, 72];

/// How long to wait after `attempts` consecutive failures.
pub fn retry_after(attempts: u32) -> Duration {
    let index = (attempts.max(1) as usize - 1).min(RETRY_STEPS_HOURS.len() - 1);
    Duration::from_secs(RETRY_STEPS_HOURS[index] * 3600)
}

/// Per-site deadlines, in memory only: a daemon restart is a good moment to
/// try again, and a stale deadline must never survive a fixed configuration.
#[derive(Default)]
pub struct RenewalBackoff {
    entries: HashMap<String, (u32, Instant)>,
}

impl RenewalBackoff {
    /// `true` when the site may be tried now (no failure recorded, or the
    /// deadline has passed).
    pub fn due(&self, slug: &str, now: Instant) -> bool {
        match self.entries.get(slug) {
            Some((_, next)) => now >= *next,
            None => true,
        }
    }

    /// Record a failed order and push the deadline back.
    pub fn fail(&mut self, slug: &str, now: Instant) {
        let attempts = self
            .entries
            .get(slug)
            .map(|(attempts, _)| *attempts)
            .unwrap_or(0)
            + 1;
        self.entries
            .insert(slug.to_string(), (attempts, now + retry_after(attempts)));
    }

    /// A successful order clears the history: the next renewal starts fresh.
    pub fn succeed(&mut self, slug: &str) {
        self.entries.remove(slug);
    }

    /// Consecutive failures of one site, for tests and logs.
    pub fn attempts(&self, slug: &str) -> u32 {
        self.entries
            .get(slug)
            .map(|(attempts, _)| *attempts)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_double_and_stop_at_three_days() {
        assert_eq!(retry_after(1), Duration::from_secs(12 * 3600));
        assert_eq!(retry_after(2), Duration::from_secs(24 * 3600));
        assert_eq!(retry_after(3), Duration::from_secs(48 * 3600));
        assert_eq!(retry_after(4), Duration::from_secs(72 * 3600));
        // A long outage must not overflow or grow forever.
        assert_eq!(retry_after(99), Duration::from_secs(72 * 3600));
        // Defensive: a zero never means \"try immediately in a loop\".
        assert_eq!(retry_after(0), Duration::from_secs(12 * 3600));
    }

    #[test]
    fn a_failed_site_is_not_retried_before_its_deadline() {
        let now = Instant::now();
        let mut gate = RenewalBackoff::default();
        assert!(gate.due("demo", now));

        gate.fail("demo", now);
        assert_eq!(gate.attempts("demo"), 1);
        assert!(!gate.due("demo", now));
        assert!(!gate.due("demo", now + Duration::from_secs(11 * 3600)));
        assert!(gate.due("demo", now + Duration::from_secs(12 * 3600)));
        // Another site is independent.
        assert!(gate.due("other", now));
    }

    #[test]
    fn a_second_failure_doubles_the_wait() {
        let now = Instant::now();
        let mut gate = RenewalBackoff::default();
        gate.fail("demo", now);
        gate.fail("demo", now);
        assert_eq!(gate.attempts("demo"), 2);
        assert!(!gate.due("demo", now + Duration::from_secs(23 * 3600)));
        assert!(gate.due("demo", now + Duration::from_secs(24 * 3600)));
    }

    #[test]
    fn success_clears_the_history() {
        let now = Instant::now();
        let mut gate = RenewalBackoff::default();
        gate.fail("demo", now);
        gate.succeed("demo");
        assert_eq!(gate.attempts("demo"), 0);
        assert!(gate.due("demo", now));
    }
}
