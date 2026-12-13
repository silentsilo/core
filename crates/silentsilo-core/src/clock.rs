//! The wall clock every dated decision reads: graces, sweeps, versions,
//! records. Transport keeps the real clock (an S3 signature, a token's
//! expiry), since a server checks it.
//!
//! With the `sim-clock` feature, which only `silentsilo-soak` turns on, the
//! clock runs ahead by the seconds written in the file that
//! `SILENTSILO_SIM_CLOCK` names, so a long run can cover months of graces in
//! hours. `SILENTSILO_SIM_SKEW`, in seconds and either sign, sets one
//! device's clock off from the others, as a machine whose clock is wrong.
//! No shipped build has the feature, so nothing it reads can move a real
//! silo's clock.

use std::time::{SystemTime, UNIX_EPOCH};

/// The current time, as the domain sees it.
#[cfg(not(feature = "sim-clock"))]
#[inline]
pub fn now() -> SystemTime {
    SystemTime::now()
}

/// The current time, as the domain sees it: the real clock plus the
/// simulated offset and this device's skew.
#[cfg(feature = "sim-clock")]
pub fn now() -> SystemTime {
    let at = SystemTime::now() + std::time::Duration::from_secs(sim::offset());
    let skew = sim::skew();
    let by = std::time::Duration::from_secs(skew.unsigned_abs());
    if skew >= 0 { at + by } else { at - by }
}

/// Seconds since the Unix epoch on [`now`].
pub fn unix_secs() -> i64 {
    now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Milliseconds since the Unix epoch on [`now`].
pub fn unix_millis() -> i64 {
    now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(feature = "sim-clock")]
mod sim {
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const VAR: &str = "SILENTSILO_SIM_CLOCK";
    /// How long a read offset is trusted before the file is read again.
    const FRESH: Duration = Duration::from_millis(500);

    static FILE: OnceLock<Option<PathBuf>> = OnceLock::new();
    static LAST: Mutex<Option<(Instant, u64)>> = Mutex::new(None);

    /// This device's skew in seconds, fixed for the process.
    pub(super) fn skew() -> i64 {
        static SKEW: OnceLock<i64> = OnceLock::new();
        *SKEW.get_or_init(|| {
            std::env::var("SILENTSILO_SIM_SKEW")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0)
        })
    }

    /// The offset in seconds; 0 without the variable or a readable file.
    pub(super) fn offset() -> u64 {
        let Some(file) = FILE.get_or_init(|| std::env::var_os(VAR).map(PathBuf::from)) else {
            return 0;
        };
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, secs)) = *last
            && at.elapsed() < FRESH
        {
            return secs;
        }
        let read: Option<u64> = std::fs::read_to_string(file)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        // A file caught mid-write keeps the last offset: the clock never
        // steps back.
        let secs = match (read, *last) {
            (Some(new), Some((_, old))) => new.max(old),
            (Some(new), None) => new,
            (None, Some((_, old))) => old,
            (None, None) => 0,
        };
        *last = Some((Instant::now(), secs));
        secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_reads_now() {
        let real = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let here = unix_secs();
        // No variable is set in a test run, so no offset applies.
        assert!((here - real).abs() <= 1, "{here} against {real}");
        assert!((unix_millis() / 1000 - here).abs() <= 1);
    }
}
