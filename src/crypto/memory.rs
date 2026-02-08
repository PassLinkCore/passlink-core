//! Memory protection utilities.
//!
//! Provides memory locking to prevent sensitive data from being swapped to disk.
//!
//! # Platform Support
//!
//! - **Unix/Linux/macOS**: Uses `mlock()` syscall
//! - **Windows**: Uses `VirtualLock()`
//!
//! # Security Considerations
//!
//! Memory locking is a defense-in-depth measure. It prevents secrets from being
//! written to swap/pagefile, which could be recovered by an attacker with
//! physical access to the disk.
//!
//! # Usage
//!
//! ```ignore
//! use passlink_core::crypto::{LockedBox, mlock_slice};
//!
//! // Lock a fixed-size secret
//! let locked_key = LockedBox::new([0u8; 32]);
//!
//! // Or lock a slice temporarily
//! let mut secret = [0u8; 64];
//! mlock_slice(&mut secret)?;
//! // ... use secret ...
//! munlock_slice(&mut secret)?;
//! ```

use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::Result;

#[cfg(feature = "mlock")]
use crate::Error;

/// A memory-locked container for sensitive data.
///
/// The data is locked in RAM (not swappable) and zeroized on drop.
/// When the `mlock` feature is disabled, this is equivalent to `Zeroizing<T>`.
#[derive(Debug)]
pub struct LockedBox<T: Zeroize + Default> {
    data: T,
    #[cfg(feature = "mlock")]
    is_locked: bool,
}

impl<T: Zeroize + Default> LockedBox<T> {
    /// Create a new locked box with the given data.
    ///
    /// Attempts to lock the memory. If locking fails (e.g., insufficient
    /// privileges), the data is still stored but not locked.
    pub fn new(data: T) -> Self {
        #[cfg(feature = "mlock")]
        {
            let mut boxed = Self {
                data,
                is_locked: false,
            };
            // Attempt to lock memory - ignore errors (best effort)
            boxed.is_locked = boxed.try_lock().is_ok();
            boxed
        }

        #[cfg(not(feature = "mlock"))]
        {
            Self { data }
        }
    }

    /// Get a reference to the data.
    pub fn as_ref(&self) -> &T {
        &self.data
    }

    /// Get a mutable reference to the data.
    pub fn as_mut(&mut self) -> &mut T {
        &mut self.data
    }

    /// Check if memory is actually locked.
    #[cfg(feature = "mlock")]
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }

    #[cfg(not(feature = "mlock"))]
    pub fn is_locked(&self) -> bool {
        false
    }

    #[cfg(feature = "mlock")]
    fn try_lock(&self) -> Result<()> {
        let ptr = &self.data as *const T as *const u8;
        let len = std::mem::size_of::<T>();

        // Safety: We're locking memory that we own
        // This is the only unsafe code in the crate when mlock feature is enabled
        #[allow(unsafe_code)]
        unsafe {
            if memsec::mlock(ptr as *mut u8, len) {
                Ok(())
            } else {
                Err(Error::Io("Failed to lock memory".to_string()))
            }
        }
    }

    #[cfg(feature = "mlock")]
    fn try_unlock(&mut self) {
        if self.is_locked {
            let ptr = &self.data as *const T as *const u8;
            let len = std::mem::size_of::<T>();

            // Safety: We're unlocking memory that we previously locked
            #[allow(unsafe_code)]
            unsafe {
                memsec::munlock(ptr as *mut u8, len);
            }
            self.is_locked = false;
        }
    }
}

impl<T: Zeroize + Default> Drop for LockedBox<T> {
    fn drop(&mut self) {
        // Zeroize first
        self.data.zeroize();

        // Then unlock
        #[cfg(feature = "mlock")]
        self.try_unlock();
    }
}

impl<T: Zeroize + Default> Zeroize for LockedBox<T> {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl<T: Zeroize + Default> ZeroizeOnDrop for LockedBox<T> {}

impl<T: Zeroize + Default> std::ops::Deref for LockedBox<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T: Zeroize + Default> std::ops::DerefMut for LockedBox<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// Lock a slice in memory.
///
/// Returns Ok(()) if successful, Err if locking failed.
/// When `mlock` feature is disabled, this is a no-op that always succeeds.
#[cfg(feature = "mlock")]
pub fn mlock_slice(slice: &mut [u8]) -> Result<()> {
    let ptr = slice.as_mut_ptr();
    let len = slice.len();

    // Safety: We're locking memory from a valid slice
    #[allow(unsafe_code)]
    unsafe {
        if memsec::mlock(ptr, len) {
            Ok(())
        } else {
            Err(Error::Io("Failed to lock memory".to_string()))
        }
    }
}

#[cfg(not(feature = "mlock"))]
pub fn mlock_slice(_slice: &mut [u8]) -> Result<()> {
    Ok(())
}

/// Unlock a previously locked slice.
///
/// When `mlock` feature is disabled, this is a no-op.
#[cfg(feature = "mlock")]
pub fn munlock_slice(slice: &mut [u8]) {
    let ptr = slice.as_mut_ptr();
    let len = slice.len();

    // Safety: We're unlocking memory from a valid slice
    #[allow(unsafe_code)]
    unsafe {
        memsec::munlock(ptr, len);
    }
}

#[cfg(not(feature = "mlock"))]
pub fn munlock_slice(_slice: &mut [u8]) {}

/// Securely compare two slices in constant time.
///
/// This uses `memsec::memeq` when available, falling back to `subtle`.
pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    #[cfg(feature = "mlock")]
    {
        // Safety: Both slices have the same length
        #[allow(unsafe_code)]
        unsafe {
            memsec::memeq(a.as_ptr(), b.as_ptr(), a.len())
        }
    }

    #[cfg(not(feature = "mlock"))]
    {
        use subtle::ConstantTimeEq;
        a.ct_eq(b).into()
    }
}

/// Securely zero memory.
///
/// Uses `memsec::memzero` when available for guaranteed zeroing.
#[cfg(feature = "mlock")]
pub fn secure_zero(slice: &mut [u8]) {
    // Safety: Valid mutable slice
    #[allow(unsafe_code)]
    unsafe {
        memsec::memzero(slice.as_mut_ptr(), slice.len());
    }
}

#[cfg(not(feature = "mlock"))]
pub fn secure_zero(slice: &mut [u8]) {
    slice.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_locked_box_basic() {
        let secret = [0x42u8; 32];
        let locked = LockedBox::new(secret);

        assert_eq!(locked.as_ref(), &[0x42u8; 32]);
    }

    #[test]
    fn test_locked_box_zeroize() {
        let secret = [0x42u8; 32];
        let mut locked = LockedBox::new(secret);

        locked.zeroize();

        assert_eq!(locked.as_ref(), &[0u8; 32]);
    }

    #[test]
    fn test_locked_box_deref() {
        let secret = [0x42u8; 32];
        let locked = LockedBox::new(secret);

        // Test Deref
        let slice: &[u8; 32] = &*locked;
        assert_eq!(slice[0], 0x42);
    }

    #[test]
    fn test_secure_compare() {
        let a = [1, 2, 3, 4, 5];
        let b = [1, 2, 3, 4, 5];
        let c = [1, 2, 3, 4, 6];

        assert!(secure_compare(&a, &b));
        assert!(!secure_compare(&a, &c));
        assert!(!secure_compare(&a, &[1, 2, 3])); // Different length
    }

    #[test]
    fn test_secure_zero() {
        let mut data = [0x42u8; 64];
        secure_zero(&mut data);

        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_mlock_slice() {
        let mut data = [0u8; 4096]; // Page-aligned size likely to work

        // Should succeed (or be a no-op if feature disabled)
        let result = mlock_slice(&mut data);
        // Don't assert success - mlock may fail without privileges

        if result.is_ok() {
            munlock_slice(&mut data);
        }
    }
}
