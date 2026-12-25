//! Integer 1-Euro filter (Q16.16).
//!
//! The 1-Euro filter is the standard answer to the touchpad trade-off:
//! slow, precise motion needs strong smoothing, fast motion needs none.
//! It adapts the low-pass cutoff to the estimated speed:
//!
//! ```text
//! dx     = (x - x_prev) / dt
//! dx_hat = lowpass(dx, d_cutoff)
//! cutoff = min_cutoff + beta * |dx_hat|
//! x_hat  = lowpass(x, cutoff)
//! ```
//!
//! Implemented entirely in Q16.16 integers: no `f64`, no `libm`, no heap.
//! A one-pole low-pass with time constant `tau = 1 / (2π·cutoff)` has
//!
//! ```text
//! alpha = 2π·cutoff·dt / (1 + 2π·cutoff·dt)
//! ```
//!
//! which is one multiply, one add and one divide per filter per frame.

use crate::fixed::{abs, clamp, div, from_int, mul, ONE, TWO_PI};

/// Cutoff frequency in Q16.16 Hz.
pub type Cutoff = i64;

/// One axis of the 1-Euro filter.
#[derive(Clone, Copy, Debug)]
pub struct OneEuro {
    min_cutoff: Cutoff,
    beta: i64,
    d_cutoff: Cutoff,
    x_prev: i64,
    dx_prev: i64,
    initialized: bool,
}

impl OneEuro {
    /// Create a filter.
    ///
    /// * `min_cutoff` — cutoff at rest (Q16.16 Hz; `1.0 Hz` = [`ONE`]).
    /// * `beta` — speed coefficient (Q16.16 Hz per `(unit/s)`).
    /// * `d_cutoff` — cutoff of the speed estimator (Q16.16 Hz).
    pub const fn new(min_cutoff: Cutoff, beta: i64, d_cutoff: Cutoff) -> Self {
        Self {
            min_cutoff,
            beta,
            d_cutoff,
            x_prev: 0,
            dx_prev: 0,
            initialized: false,
        }
    }

    /// A filter tuned for pointer coordinates in pixels.
    pub const fn pointer_default() -> Self {
        // 1.0 Hz at rest (no jitter), 0.01 Hz per px/s so a 1000 px/s flick
        // raises the cutoff to ~11 Hz (about one frame of lag at 125 Hz),
        // and a 5 Hz speed estimator so the adaptation itself is quick.
        Self::new(ONE, 655, 5 * ONE)
    }

    /// Drop the history; the next sample is taken verbatim.
    pub fn reset(&mut self) {
        self.initialized = false;
        self.x_prev = 0;
        self.dx_prev = 0;
    }

    /// True once a sample has been filtered.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Filter one sample taken `dt_ms` after the previous one.
    ///
    /// The first sample is returned unchanged, so a finger landing on the
    /// pad never makes the cursor jump from `(0, 0)`.
    pub fn update(&mut self, x: i64, dt_ms: u32) -> i64 {
        if !self.initialized || dt_ms == 0 {
            self.initialized = true;
            self.x_prev = x;
            self.dx_prev = 0;
            return x;
        }
        // dt in Q16.16 seconds, clamped to [1 ms, 250 ms] so a stalled
        // scheduler tick cannot turn the filter into a bypass.
        let dt = div(from_int(dt_ms.clamp(1, 250) as i32), from_int(1000));
        let delta = x - self.x_prev;
        let dx = div(delta, dt);
        let alpha_d = smoothing(self.d_cutoff, dt);
        let dx_hat = self.dx_prev + mul(alpha_d, dx - self.dx_prev);
        let speed = abs(dx_hat);
        let cutoff = self.min_cutoff + mul(self.beta, speed);
        let alpha = smoothing(cutoff, dt);
        let x_hat = self.x_prev + mul(alpha, x - self.x_prev);
        self.x_prev = x_hat;
        self.dx_prev = dx_hat;
        x_hat
    }

    /// Most recent filtered value.
    pub const fn value(&self) -> i64 {
        self.x_prev
    }

    /// Most recent speed estimate in Q16.16 units/second.
    pub const fn speed(&self) -> i64 {
        self.dx_prev
    }
}

/// One-pole smoothing coefficient for `cutoff` and sample period `dt`.
///
/// `alpha` is clamped to `[0, ONE]` so a pathological cutoff cannot produce
/// extrapolating gains.
pub fn smoothing(cutoff: Cutoff, dt: i64) -> i64 {
    if cutoff <= 0 || dt <= 0 {
        return 0;
    }
    let omega = mul(TWO_PI, cutoff);
    let wdt = mul(omega, dt);
    if wdt <= 0 {
        return 0;
    }
    let denominator = ONE.saturating_add(wdt);
    clamp(div(wdt, denominator), 0, ONE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixed::{from_int, to_int};

    #[test]
    fn first_sample_passes_through() {
        let mut filter = OneEuro::pointer_default();
        assert_eq!(filter.update(from_int(100), 8), from_int(100));
        assert!(filter.is_initialized());
    }

    #[test]
    fn jitter_is_attenuated_when_slow() {
        let mut filter = OneEuro::pointer_default();
        let mut out = 0;
        let mut idx = 0;
        while idx < 120 {
            // ±1 px jitter around 100 px, 125 Hz.
            let jitter = if idx % 2 == 0 { 1 } else { -1 };
            out = filter.update(from_int(100 + jitter), 8);
            idx += 1;
        }
        // The filtered output must sit within a fraction of a pixel of 100.
        let error = abs(out - from_int(100));
        assert!(error < from_int(1), "jitter leaked: error={error}");
    }

    #[test]
    fn fast_motion_is_not_delayed() {
        let mut filter = OneEuro::pointer_default();
        filter.update(from_int(0), 8);
        // A 5000 px/s flick: after four 40 px frames the filtered position
        // must be within about one frame of the raw position.
        let mut out = 0;
        let mut step = 40;
        while step <= 160 {
            out = to_int(filter.update(from_int(step), 8));
            step += 40;
        }
        assert!(out >= 100, "fast motion was over-smoothed: {out}px");
    }

    #[test]
    fn smoothing_stays_in_unit_interval() {
        let dt = div(from_int(8), from_int(1000));
        assert_eq!(smoothing(0, dt), 0);
        let alpha = smoothing(ONE, dt);
        assert!(alpha > 0 && alpha <= ONE);
        let alpha = smoothing(1_000 * ONE, dt);
        assert!(alpha > 0 && alpha <= ONE);
    }
}
