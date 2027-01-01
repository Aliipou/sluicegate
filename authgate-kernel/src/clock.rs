//! D-26: caller-supplied clock for the legacy claims engine under the `embedded`
//! feature. Targets without a system clock must install one before verifying.
//!
//! Expiry is never disabled: with no clock installed, `caller_now()` is `None`
//! and the engine treats "now" as +infinity, so every claim that has an
//! `expires_at` is expired (fail closed). Claims without `expires_at` are
//! unaffected. A clock returning NaN also fails closed (`NaN <= t` is false).
//!
//! NOTE: the crate is not `no_std` today (it uses std throughout); this module
//! uses `std::sync::OnceLock`. A real bare-metal build needs a `core`-only cell.

use std::sync::OnceLock;

static CLOCK: OnceLock<fn() -> f64> = OnceLock::new();

/// Install the caller's clock (Unix seconds). Once only: a later call is refused,
/// so code that runs after start-up cannot rewind time for the engine.
pub fn install_clock(clock: fn() -> f64) -> Result<(), &'static str> {
    CLOCK.set(clock).map_err(|_| "clock already installed")
}

/// The caller's current time, if a clock was installed.
pub fn caller_now() -> Option<f64> {
    CLOCK.get().map(|f| f())
}
