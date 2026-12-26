//! Q16.16 fixed-point arithmetic helpers.
//!
//! Every coordinate, velocity and filter coefficient in this crate is an
//! `i64` holding a signed Q16.16 value. Integer middleware keeps the driver
//! free of floating point (no FPU save/restore in the interrupt path, no
//! `libm`, identical results on every CPU) while still giving ~15 µpx
//! resolution and enough range for screen-sized velocities.

/// Fractional bits of a Q16.16 value.
pub const FRAC_BITS: u32 = 16;
/// One in Q16.16.
pub const ONE: i64 = 1 << FRAC_BITS;
/// Half in Q16.16.
pub const HALF: i64 = ONE / 2;
/// `2π` in Q16.16 (411_774.6… rounded).
pub const TWO_PI: i64 = 411_775;

/// Convert an integer to Q16.16.
pub const fn from_int(value: i32) -> i64 {
    (value as i64) << FRAC_BITS
}

/// Convert Q16.16 to the nearest integer.
pub const fn to_int(value: i64) -> i32 {
    // `+0.5` then an arithmetic shift (floor) is round-half-up for both
    // signs, which keeps the cursor symmetric for left/right motion.
    ((value + HALF) >> FRAC_BITS) as i32
}

/// Q16.16 multiply (`a * b`), saturating at the `i64` limits.
pub fn mul(a: i64, b: i64) -> i64 {
    let product = (a as i128) * (b as i128);
    let shifted = product >> FRAC_BITS;
    if shifted > i64::MAX as i128 {
        i64::MAX
    } else if shifted < i64::MIN as i128 {
        i64::MIN
    } else {
        shifted as i64
    }
}

/// Q16.16 divide (`a / b`); returns `0` for a zero divisor.
pub fn div(a: i64, b: i64) -> i64 {
    if b == 0 {
        return 0;
    }
    let scaled = ((a as i128) << FRAC_BITS) / (b as i128);
    if scaled > i64::MAX as i128 {
        i64::MAX
    } else if scaled < i64::MIN as i128 {
        i64::MIN
    } else {
        scaled as i64
    }
}

/// Clamp `value` into `[min, max]`.
pub const fn clamp(value: i64, min: i64, max: i64) -> i64 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

/// Absolute value with `i64::MIN` saturation.
pub const fn abs(value: i64) -> i64 {
    if value == i64::MIN {
        i64::MAX
    } else if value < 0 {
        -value
    } else {
        value
    }
}

/// Linear interpolation `a + (b - a) * t` with `t` in Q16.16 `[0, 1]`.
pub fn lerp(a: i64, b: i64, t: i64) -> i64 {
    let t = clamp(t, 0, ONE);
    a + mul(b - a, t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_and_div_round_trip() {
        let a = from_int(3) + HALF; // 3.5
        let b = from_int(2);
        assert_eq!(to_int(mul(a, b)), 7);
        assert_eq!(to_int(div(mul(a, b), b)), 3);
    }

    #[test]
    fn negative_rounding_is_symmetric() {
        assert_eq!(to_int(from_int(-2) - HALF / 2), -2);
        assert_eq!(to_int(from_int(-2) - HALF), -2);
        assert_eq!(to_int(from_int(-2) - HALF - 1), -3);
    }

    #[test]
    fn div_by_zero_is_zero() {
        assert_eq!(div(from_int(5), 0), 0);
    }
}
