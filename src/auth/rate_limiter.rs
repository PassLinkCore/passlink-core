//! Rate limiting for password verification attempts.
//!
//! # Security
//!
//! Protects against brute-force attacks by implementing exponential backoff.
//! Even though Argon2id is slow, rate limiting adds defense in depth.

use std::time::{Duration, Instant};

/// Configuration for rate limiting.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum failed attempts before lockout.
    pub max_attempts: u32,
    /// Base delay after first failure (doubles with each attempt).
    pub base_delay: Duration,
    /// Maximum delay cap.
    pub max_delay: Duration,
    /// Time window for counting attempts (resets after this).
    pub window: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(300), // 5 minutes max
            window: Duration::from_secs(900),    // 15 minute window
        }
    }
}

/// Rate limiter state.
#[derive(Debug)]
pub struct RateLimiter {
    /// Configuration.
    config: RateLimitConfig,
    /// Number of failed attempts in current window.
    failed_attempts: u32,
    /// When the first failure in current window occurred.
    window_start: Option<Instant>,
    /// When the current lockout ends (if any).
    lockout_until: Option<Instant>,
}

impl RateLimiter {
    /// Create new rate limiter with default config.
    pub fn new() -> Self {
        Self::with_config(RateLimitConfig::default())
    }

    /// Create rate limiter with custom config.
    pub fn with_config(config: RateLimitConfig) -> Self {
        Self {
            config,
            failed_attempts: 0,
            window_start: None,
            lockout_until: None,
        }
    }

    /// Check if an attempt is allowed.
    ///
    /// Returns `Ok(())` if attempt is allowed, or `Err` with remaining lockout duration.
    pub fn check(&mut self) -> Result<(), Duration> {
        let now = Instant::now();

        // Check if window has expired and reset if so
        if let Some(start) = self.window_start {
            if now.duration_since(start) > self.config.window {
                self.reset();
            }
        }

        // Check if we're in lockout period
        if let Some(until) = self.lockout_until {
            if now < until {
                return Err(until.duration_since(now));
            }
            // Lockout expired, clear it
            self.lockout_until = None;
        }

        Ok(())
    }

    /// Record a successful attempt (resets the limiter).
    pub fn record_success(&mut self) {
        self.reset();
    }

    /// Record a failed attempt.
    ///
    /// Returns the delay that must be waited before next attempt (if any).
    pub fn record_failure(&mut self) -> Option<Duration> {
        let now = Instant::now();

        // Start window if this is first failure
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }

        self.failed_attempts += 1;

        // Calculate exponential backoff delay
        if self.failed_attempts >= self.config.max_attempts {
            // Calculate delay: base_delay * 2^(attempts - max_attempts)
            let exponent = self.failed_attempts.saturating_sub(self.config.max_attempts);
            let multiplier = 2u64.saturating_pow(exponent);
            let delay = self.config.base_delay.saturating_mul(multiplier as u32);
            let delay = delay.min(self.config.max_delay);

            self.lockout_until = Some(now + delay);
            Some(delay)
        } else {
            None
        }
    }

    /// Reset the rate limiter.
    pub fn reset(&mut self) {
        self.failed_attempts = 0;
        self.window_start = None;
        self.lockout_until = None;
    }

    /// Get current failed attempt count.
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Get remaining attempts before lockout.
    pub fn remaining_attempts(&self) -> u32 {
        self.config.max_attempts.saturating_sub(self.failed_attempts)
    }

    /// Check if currently locked out.
    pub fn is_locked_out(&self) -> bool {
        if let Some(until) = self.lockout_until {
            Instant::now() < until
        } else {
            false
        }
    }

    /// Get remaining lockout duration.
    pub fn lockout_remaining(&self) -> Option<Duration> {
        self.lockout_until.and_then(|until| {
            let now = Instant::now();
            if now < until {
                Some(until.duration_since(now))
            } else {
                None
            }
        })
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_rate_limiter_allows_initial_attempts() {
        let mut limiter = RateLimiter::new();

        // First few attempts should be allowed
        for _ in 0..4 {
            assert!(limiter.check().is_ok());
            limiter.record_failure();
        }
    }

    #[test]
    fn test_rate_limiter_locks_after_max_attempts() {
        let mut limiter = RateLimiter::with_config(RateLimitConfig {
            max_attempts: 3,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(10),
            window: Duration::from_secs(60),
        });

        // First 3 attempts allowed
        for _ in 0..3 {
            assert!(limiter.check().is_ok());
            limiter.record_failure();
        }

        // 4th attempt triggers lockout
        assert!(limiter.check().is_err());
        assert!(limiter.is_locked_out());
    }

    #[test]
    fn test_rate_limiter_exponential_backoff() {
        let mut limiter = RateLimiter::with_config(RateLimitConfig {
            max_attempts: 3,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(10),
            window: Duration::from_secs(60),
        });

        // First 2 attempts - no delay (under max_attempts threshold)
        assert!(limiter.record_failure().is_none()); // attempt 1
        assert!(limiter.record_failure().is_none()); // attempt 2

        // 3rd attempt hits max_attempts - base delay (100ms)
        let delay = limiter.record_failure();
        assert!(delay.is_some());
        assert!(delay.unwrap() >= Duration::from_millis(100));

        // 4th attempt - doubled delay (200ms)
        // Wait for lockout to expire first
        thread::sleep(Duration::from_millis(150));
        let delay = limiter.record_failure();
        assert!(delay.is_some());
        assert!(delay.unwrap() >= Duration::from_millis(200));
    }

    #[test]
    fn test_rate_limiter_resets_on_success() {
        let mut limiter = RateLimiter::with_config(RateLimitConfig {
            max_attempts: 3,
            ..Default::default()
        });

        // Fail a few times
        limiter.record_failure();
        limiter.record_failure();
        assert_eq!(limiter.failed_attempts(), 2);

        // Success resets
        limiter.record_success();
        assert_eq!(limiter.failed_attempts(), 0);
        assert!(!limiter.is_locked_out());
    }

    #[test]
    fn test_rate_limiter_max_delay_cap() {
        let mut limiter = RateLimiter::with_config(RateLimitConfig {
            max_attempts: 1,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(5),
            window: Duration::from_secs(600),
        });

        // Many failures
        for _ in 0..20 {
            limiter.record_failure();
        }

        // Delay should be capped at max_delay
        if let Some(remaining) = limiter.lockout_remaining() {
            assert!(remaining <= Duration::from_secs(5));
        }
    }
}
