//! Authentication module.
//!
//! Handles:
//! - Master password validation
//! - Biometric authentication preparation
//! - Session management
//! - Rate limiting for brute-force protection

mod master_key;
mod session;
mod rate_limiter;

pub use master_key::{MasterKey, MasterKeyManager};
pub use session::{AuthSession, SessionToken};
pub use rate_limiter::{RateLimiter, RateLimitConfig};
