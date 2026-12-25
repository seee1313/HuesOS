//! Integer-only touchpad processing for HuesOS.
//!
//! Two layers live here:
//!
//! * [`fixed`] and [`one_euro`] — Q16.16 arithmetic and the 1-Euro filter
//!   used to remove cursor jitter without adding lag on fast motion;
//! * [`pipeline`] — the state machine that turns decoded HID contacts into
//!   `'m'` pointer packets: tap-to-click, two-finger scrolling and inertia.
//!
//! Nothing in this crate allocates, uses floating point or depends on
//! `std`, so the same code runs in the ring-3 touchpad driver and in host
//! tests.

#![no_std]
#![forbid(unsafe_code)]

pub mod fixed;
pub mod one_euro;
pub mod pipeline;

pub use fixed::{abs, clamp, div, from_int, mul, to_int, ONE, TWO_PI};
pub use one_euro::{smoothing, Cutoff, OneEuro};
pub use pipeline::{PointerPacket, TouchConfig, TouchPipeline};
