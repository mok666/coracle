//! `ClockPort` implementations for Adapter 2.
//!
//! Normal Standalone execution uses the wall clock so that Lease TTLs expire in real
//! time. The deterministic manual clock is opt-in for tests (`ClockMode::Manual`).

use coracle_core::ManualClock;
use coracle_ports::{ApiError, ClockPort};

/// Which clock the Standalone runtime wires into the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockMode {
    /// Real wall-clock epoch milliseconds (production default).
    System,
    /// Deterministic test clock starting at the given epoch milliseconds.
    Manual(u64),
}

/// Runtime clock wired into the Standalone `ControlPlane`.
#[derive(Debug, Clone)]
pub enum RuntimeClock {
    System,
    Manual(ManualClock),
}

impl RuntimeClock {
    #[must_use]
    pub const fn from_mode(mode: ClockMode) -> Self {
        match mode {
            ClockMode::System => Self::System,
            ClockMode::Manual(start) => Self::Manual(ManualClock::new(start)),
        }
    }

    /// Advances a manual test clock. Fails closed on the real system clock.
    pub fn advance(&mut self, delta_ms: u64) -> Result<u64, ApiError> {
        match self {
            Self::Manual(c) => c.advance(delta_ms),
            Self::System => Err(ApiError::Invalid {
                reason: "the system clock cannot be advanced manually".to_owned(),
            }),
        }
    }
}

impl ClockPort for RuntimeClock {
    fn now_millis(&self) -> u64 {
        match self {
            Self::System => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            Self::Manual(c) => c.now_millis(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_is_real_time_and_manual_is_deterministic() {
        let sys = RuntimeClock::from_mode(ClockMode::System);
        // After 2020-01-01: proves the CLI no longer runs on a frozen t=0 clock.
        assert!(sys.now_millis() > 1_577_836_800_000);
        let mut sys = sys;
        assert!(sys.advance(1).is_err());
        let mut m = RuntimeClock::from_mode(ClockMode::Manual(5));
        assert_eq!(m.advance(10).unwrap(), 15);
        assert_eq!(m.now_millis(), 15);
    }
}
