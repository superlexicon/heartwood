use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Monotonic 64-bit Hybrid Logical Clock (`[48-bit physical_ms | 16-bit logical_counter]`).
/// Stamps every Raft Group Commit batch deterministically so `:hlc_now` produces
/// identical timestamps across all `x` replicas regardless of local wall-clock skew.
pub struct HlcClock {
    state: AtomicU64,
}

impl Default for HlcClock {
    fn default() -> Self {
        Self::new()
    }
}

impl HlcClock {
    pub fn new() -> Self {
        let now_ms = physical_now_ms();
        Self {
            state: AtomicU64::new(now_ms << 16),
        }
    }

    pub fn tick_local(&self) -> u64 {
        let phys = physical_now_ms();
        loop {
            let prev = self.state.load(Ordering::Acquire);
            let prev_phys = prev >> 16;
            let prev_log = prev & 0xFFFF;

            let next = if phys > prev_phys {
                phys << 16
            } else {
                let next_log = (prev_log + 1).min(0xFFFF);
                let carry_phys = if prev_log + 1 > 0xFFFF {
                    prev_phys + 1
                } else {
                    prev_phys
                };
                (carry_phys << 16) | next_log
            };

            if self
                .state
                .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }

    pub fn observe_remote(&self, remote_hlc: u64) -> u64 {
        let phys = physical_now_ms();
        let rem_phys = remote_hlc >> 16;
        let rem_log = remote_hlc & 0xFFFF;

        loop {
            let prev = self.state.load(Ordering::Acquire);
            let prev_phys = prev >> 16;
            let prev_log = prev & 0xFFFF;

            let max_phys = phys.max(prev_phys).max(rem_phys);
            let next_log = if max_phys == prev_phys && max_phys == rem_phys {
                prev_log.max(rem_log) + 1
            } else if max_phys == prev_phys {
                prev_log + 1
            } else if max_phys == rem_phys {
                rem_log + 1
            } else {
                0
            };

            let next = (max_phys << 16) | (next_log & 0xFFFF);
            if self
                .state
                .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }
}

fn physical_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
