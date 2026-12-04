use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum WatchdogError {
    #[error("warning RSS threshold must be greater than zero")]
    InvalidWarningThreshold,
    #[error("critical RSS threshold must be greater than the warning threshold")]
    InvalidCriticalThreshold,
    #[error("memory sample is invalid: {0}")]
    InvalidSample(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryWatchdogState {
    Normal,
    Warning,
    CircuitBreaker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ts_rs::TS)]
pub enum DeviceTier {
    DesktopRegular,
    MobileRestricted,
}

/// Configurable safety thresholds. Defaults are conservative contract values,
/// not measured device performance claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ts_rs::TS)]
pub struct MemoryBudget {
    pub warning_rss_mib: u64,
    pub critical_rss_mib: u64,
}

impl MemoryBudget {
    pub fn validate(self) -> Result<(), WatchdogError> {
        if self.warning_rss_mib == 0 {
            return Err(WatchdogError::InvalidWarningThreshold);
        }
        if self.critical_rss_mib <= self.warning_rss_mib {
            return Err(WatchdogError::InvalidCriticalThreshold);
        }
        Ok(())
    }
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self {
            warning_rss_mib: 256,
            critical_rss_mib: 512,
        }
    }
}

impl DeviceTier {
    pub fn budget(self) -> MemoryBudget {
        match self {
            Self::DesktopRegular => MemoryBudget {
                warning_rss_mib: 256,
                critical_rss_mib: 512,
            },
            Self::MobileRestricted => MemoryBudget {
                warning_rss_mib: 128,
                critical_rss_mib: 256,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, ts_rs::TS)]
pub struct MemorySample {
    pub process_rss_mib: u64,
    pub available_memory_percent: f64,
}

impl MemorySample {
    pub fn new(process_rss_mib: u64, available_memory_percent: f64) -> Result<Self, WatchdogError> {
        if !(0.0..=100.0).contains(&available_memory_percent) {
            return Err(WatchdogError::InvalidSample(
                "available-memory-percent must be finite and between 0 and 100",
            ));
        }
        Ok(Self {
            process_rss_mib,
            available_memory_percent,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ts_rs::TS)]
pub enum MemoryTransitionReason {
    Normal,
    WarningRss,
    LowAvailableMemory,
    CriticalRss,
    CriticalAvailableMemory,
    WarningRecovered,
    WarningHysteresis,
    CircuitBreakerRecovered,
    CircuitBreakerHysteresis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ts_rs::TS)]
pub enum MemoryAction {
    None,
    ReleaseCachesAndReducePolling,
    CancelHeavyWorkAndPersistDrafts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ts_rs::TS)]
pub struct MemoryTransition {
    pub from: MemoryWatchdogState,
    pub to: MemoryWatchdogState,
    pub reason: MemoryTransitionReason,
    pub action: MemoryAction,
}

impl MemoryTransition {
    pub fn changed(self) -> bool {
        self.from != self.to
    }
}

/// Three-state watchdog with the hysteresis intervals from the architecture:
/// Warning enters below 15% available or at warning RSS; Normal requires at
/// least 20% available and RSS below 90% of warning; Circuit-Breaker enters
/// below 5% available or at critical RSS and recovers only at 10% available
/// with RSS below 90% of critical.
#[derive(Clone, Debug)]
pub struct MemoryWatchdog {
    budget: MemoryBudget,
    state: MemoryWatchdogState,
}

impl fmt::Display for MemoryWatchdogState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => formatter.write_str("normal"),
            Self::Warning => formatter.write_str("warning"),
            Self::CircuitBreaker => formatter.write_str("circuit-breaker"),
        }
    }
}

impl MemoryWatchdog {
    pub fn new(budget: MemoryBudget) -> Result<Self, WatchdogError> {
        budget.validate()?;
        Ok(Self {
            budget,
            state: MemoryWatchdogState::Normal,
        })
    }

    pub fn for_device(device: DeviceTier) -> Result<Self, WatchdogError> {
        Self::new(device.budget())
    }

    pub const fn state(&self) -> MemoryWatchdogState {
        self.state
    }

    pub const fn budget(&self) -> MemoryBudget {
        self.budget
    }

    pub fn observe(&mut self, sample: MemorySample) -> Result<MemoryTransition, WatchdogError> {
        MemorySample::new(sample.process_rss_mib, sample.available_memory_percent)?;
        let from = self.state;
        let critical_rss = sample.process_rss_mib >= self.budget.critical_rss_mib;
        let critical_available = sample.available_memory_percent < 5.0;

        let (to, reason) = if critical_rss || critical_available {
            (
                MemoryWatchdogState::CircuitBreaker,
                if critical_rss {
                    MemoryTransitionReason::CriticalRss
                } else {
                    MemoryTransitionReason::CriticalAvailableMemory
                },
            )
        } else {
            match self.state {
                MemoryWatchdogState::Normal => {
                    if sample.process_rss_mib >= self.budget.warning_rss_mib {
                        (
                            MemoryWatchdogState::Warning,
                            MemoryTransitionReason::WarningRss,
                        )
                    } else if sample.available_memory_percent < 15.0 {
                        (
                            MemoryWatchdogState::Warning,
                            MemoryTransitionReason::LowAvailableMemory,
                        )
                    } else {
                        (MemoryWatchdogState::Normal, MemoryTransitionReason::Normal)
                    }
                }
                MemoryWatchdogState::Warning => {
                    let rss_recovered = (sample.process_rss_mib as u128 * 10)
                        < (self.budget.warning_rss_mib as u128 * 9);
                    if rss_recovered && sample.available_memory_percent >= 20.0 {
                        (
                            MemoryWatchdogState::Normal,
                            MemoryTransitionReason::WarningRecovered,
                        )
                    } else {
                        let reason = if sample.process_rss_mib >= self.budget.warning_rss_mib {
                            MemoryTransitionReason::WarningRss
                        } else if sample.available_memory_percent < 15.0 {
                            MemoryTransitionReason::LowAvailableMemory
                        } else {
                            MemoryTransitionReason::WarningHysteresis
                        };
                        (MemoryWatchdogState::Warning, reason)
                    }
                }
                MemoryWatchdogState::CircuitBreaker => {
                    let rss_recovered = (sample.process_rss_mib as u128 * 10)
                        < (self.budget.critical_rss_mib as u128 * 9);
                    if rss_recovered && sample.available_memory_percent >= 10.0 {
                        (
                            MemoryWatchdogState::Warning,
                            MemoryTransitionReason::CircuitBreakerRecovered,
                        )
                    } else {
                        let reason = if critical_rss {
                            MemoryTransitionReason::CriticalRss
                        } else {
                            MemoryTransitionReason::CircuitBreakerHysteresis
                        };
                        (MemoryWatchdogState::CircuitBreaker, reason)
                    }
                }
            }
        };

        self.state = to;
        Ok(MemoryTransition {
            from,
            to,
            reason,
            action: match to {
                MemoryWatchdogState::Normal => MemoryAction::None,
                MemoryWatchdogState::Warning => MemoryAction::ReleaseCachesAndReducePolling,
                MemoryWatchdogState::CircuitBreaker => {
                    MemoryAction::CancelHeavyWorkAndPersistDrafts
                }
            },
        })
    }
}
