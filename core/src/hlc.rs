//! Hybrid logical clock.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Hybrid logical clock timestamp. Ordering is (wall_ms, counter, device).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u32,
    pub device: Uuid,
}

/// Per-device clock producing strictly increasing [`Hlc`] values.
#[derive(Debug, Clone)]
pub struct HlcClock {
    device: Uuid,
    last: Hlc,
}

impl HlcClock {
    pub fn new(device: Uuid) -> Self {
        Self {
            device,
            last: Hlc {
                wall_ms: 0,
                counter: 0,
                device,
            },
        }
    }

    /// Next timestamp, strictly greater than every earlier one and anything observed.
    pub fn now(&mut self, wall_ms: u64) -> Hlc {
        let (wall, counter) = if wall_ms > self.last.wall_ms {
            (wall_ms, 0)
        } else {
            match self.last.counter.checked_add(1) {
                Some(c) => (self.last.wall_ms, c),
                None => (self.last.wall_ms.saturating_add(1), 0),
            }
        };
        self.last = Hlc {
            wall_ms: wall,
            counter,
            device: self.device,
        };
        self.last
    }

    /// Raise the clock to a timestamp seen from another device.
    pub fn observe(&mut self, seen: &Hlc) {
        if (seen.wall_ms, seen.counter) > (self.last.wall_ms, self.last.counter) {
            self.last = Hlc {
                wall_ms: seen.wall_ms,
                counter: seen.counter,
                device: self.device,
            };
        }
    }
}
