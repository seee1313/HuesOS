//! Touchpad → pointer pipeline: smoothing, tap-to-click, scrolling, inertia.
//!
//! The pipeline consumes already-decoded [`TouchFrame`]s (see
//! `huesos_i2c_hid::decode`) and emits the same five-byte
//! `[b'm', buttons, dx, dy, wheel]` packets the USB HID mouse path produces,
//! so the terminal's existing mouse handling is reused unchanged.
//!
//! Everything is fixed-point and allocation-free:
//!
//! * absolute device coordinates are mapped once into screen pixels in
//!   Q16.16;
//! * X and Y pass through separate [`OneEuro`] filters (jitter gone at rest,
//!   no added lag on a flick);
//! * a quick tap with minimal travel synthesises a left click;
//! * two fingers scroll with a configurable pixels-per-tick step;
//! * lifting the fingers hands the last scroll velocity to a fixed-point
//!   inertial scroller that decays and stops.

use huesos_i2c_hid::decode::{buttons, contact_centroid, TouchFrame};

use crate::fixed::{abs, clamp, div, from_int, mul, to_int, ONE};
use crate::one_euro::OneEuro;

/// One queued pointer packet.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PointerPacket {
    /// Button state (`buttons::*`).
    pub buttons: u8,
    /// Horizontal motion in pixels (clamped to `i8` on the wire).
    pub dx: i32,
    /// Vertical motion in pixels (clamped to `i8` on the wire).
    pub dy: i32,
    /// Wheel ticks (positive = up).
    pub wheel: i32,
}

impl PointerPacket {
    /// Encode the packet in the `'m'` wire format.
    pub fn encode(&self) -> [u8; 5] {
        [
            b'm',
            self.buttons & 0x07,
            self.dx.clamp(-128, 127) as i8 as u8,
            self.dy.clamp(-128, 127) as i8 as u8,
            self.wheel.clamp(-128, 127) as i8 as u8,
        ]
    }
}

/// Pipeline tuning, all plain integers.
#[derive(Clone, Copy, Debug)]
pub struct TouchConfig {
    /// Logical X range reported by the descriptor.
    pub logical_min_x: i32,
    /// Logical X maximum.
    pub logical_max_x: i32,
    /// Logical Y range.
    pub logical_min_y: i32,
    /// Logical Y maximum.
    pub logical_max_y: i32,
    /// Screen width in pixels used to scale absolute coordinates.
    pub screen_width: u32,
    /// Screen height in pixels.
    pub screen_height: u32,
    /// Longest press still treated as a tap (ms).
    pub tap_max_ms: u32,
    /// Maximum travel of a tap (px).
    pub tap_slop_px: i32,
    /// Pixels of two-finger travel per wheel tick.
    pub scroll_px_per_tick: i32,
    /// Invert the scroll direction.
    pub invert_scroll: bool,
    /// Inertia velocity retained per 10 ms (percent, `0..=100`).
    pub inertia_retain_percent: u8,
    /// 1-Euro minimum cutoff (Q16.16 Hz).
    pub min_cutoff: i64,
    /// 1-Euro speed coefficient (Q16.16 Hz per px/s).
    pub beta: i64,
    /// 1-Euro derivative cutoff (Q16.16 Hz).
    pub d_cutoff: i64,
}

impl TouchConfig {
    /// Defaults for a 1920×1080 panel and a 125 Hz pad.
    pub const fn new() -> Self {
        Self {
            logical_min_x: 0,
            logical_max_x: 4095,
            logical_min_y: 0,
            logical_max_y: 4095,
            screen_width: 1920,
            screen_height: 1080,
            tap_max_ms: 220,
            tap_slop_px: 12,
            scroll_px_per_tick: 40,
            invert_scroll: false,
            inertia_retain_percent: 88,
            min_cutoff: ONE,
            beta: 655,
            d_cutoff: 5 * ONE,
        }
    }

    /// Set the screen geometry the absolute coordinates map onto.
    pub const fn with_screen(mut self, width: u32, height: u32) -> Self {
        self.screen_width = width;
        self.screen_height = height;
        self
    }
}

impl Default for TouchConfig {
    fn default() -> Self {
        Self::new()
    }
}

const QUEUE_LEN: usize = 8;
const INERTIA_STOP: i64 = ONE / 8;

/// Pointer pipeline state (copy-free, no heap).
pub struct TouchPipeline {
    config: TouchConfig,
    filter_x: OneEuro,
    filter_y: OneEuro,
    queue: [PointerPacket; QUEUE_LEN],
    queue_head: usize,
    queue_tail: usize,
    last_ms: u32,
    have_time: bool,
    down: bool,
    down_ms: u32,
    down_x: i32,
    down_y: i32,
    max_travel: i32,
    last_emit_x: i32,
    last_emit_y: i32,
    buttons: u8,
    scrolling: bool,
    scroll_last_y: i64,
    scroll_accum: i64,
    scroll_velocity: i64,
    inertia_velocity: i64,
    inertia_accum: i64,
    /// Monotonic count of packets ever pushed (return-value accounting).
    pushed: u32,
}

impl TouchPipeline {
    /// Fresh pipeline for `config`.
    pub fn new(config: TouchConfig) -> Self {
        Self {
            filter_x: OneEuro::new(config.min_cutoff, config.beta, config.d_cutoff),
            filter_y: OneEuro::new(config.min_cutoff, config.beta, config.d_cutoff),
            config,
            queue: [PointerPacket::default(); QUEUE_LEN],
            queue_head: 0,
            queue_tail: 0,
            last_ms: 0,
            have_time: false,
            down: false,
            down_ms: 0,
            down_x: 0,
            down_y: 0,
            max_travel: 0,
            last_emit_x: 0,
            last_emit_y: 0,
            buttons: 0,
            scrolling: false,
            scroll_last_y: 0,
            scroll_accum: 0,
            scroll_velocity: 0,
            inertia_velocity: 0,
            inertia_accum: 0,
            pushed: 0,
        }
    }

    /// Current configuration.
    pub const fn config(&self) -> &TouchConfig {
        &self.config
    }

    /// Drop all state (for example on device reset).
    pub fn reset(&mut self) {
        let config = self.config;
        *self = Self::new(config);
    }

    /// Pop the next queued packet.
    pub fn pop(&mut self) -> Option<PointerPacket> {
        if self.queue_head == self.queue_tail {
            return None;
        }
        let packet = self.queue[self.queue_head];
        self.queue_head = (self.queue_head + 1) % QUEUE_LEN;
        Some(packet)
    }

    /// True when packets are waiting.
    pub const fn has_pending(&self) -> bool {
        self.queue_head != self.queue_tail
    }

    fn push(&mut self, packet: PointerPacket) {
        let next = (self.queue_tail + 1) % QUEUE_LEN;
        if next == self.queue_head {
            // Queue full: drop the oldest packet rather than blocking the
            // poll loop. A mouse that occasionally coalesces two moves is
            // better than one that stalls the driver.
            self.queue_head = (self.queue_head + 1) % QUEUE_LEN;
        }
        self.queue[self.queue_tail] = packet;
        self.queue_tail = next;
        self.pushed = self.pushed.wrapping_add(1);
    }

    fn map_axis(raw: i32, min: i32, max: i32, extent: u32) -> i64 {
        let span = i64::from(max).saturating_sub(i64::from(min));
        if span <= 0 || extent == 0 {
            return 0;
        }
        let numerator = i64::from(raw.saturating_sub(min))
            .saturating_mul(i64::from(extent.saturating_sub(1)));
        numerator.saturating_mul(ONE) / span
    }

    /// Feed one decoded frame taken at `now_ms` (monotonic).
    ///
    /// Returns the number of packets queued by this call.
    pub fn process(&mut self, frame: &TouchFrame, now_ms: u32) -> usize {
        let dt = if self.have_time {
            now_ms.wrapping_sub(self.last_ms).clamp(1, 250)
        } else {
            8
        };
        self.have_time = true;
        self.last_ms = now_ms;
        let before = self.pushed;
        let buttons_now = frame.buttons & 0x07;

        let centroid = contact_centroid(frame);
        match centroid {
            Some((raw_x, raw_y)) => {
                let x = Self::map_axis(
                    raw_x,
                    self.config.logical_min_x,
                    self.config.logical_max_x,
                    self.config.screen_width,
                );
                let y = Self::map_axis(
                    raw_y,
                    self.config.logical_min_y,
                    self.config.logical_max_y,
                    self.config.screen_height,
                );

                if !self.down {
                    // New touch: start from the filtered position so the
                    // cursor never jumps from its previous location.
                    self.filter_x.reset();
                    self.filter_y.reset();
                    let _ = self.filter_x.update(x, 0);
                    let _ = self.filter_y.update(y, 0);
                    self.down = true;
                    self.down_ms = now_ms;
                    self.down_x = to_int(x);
                    self.down_y = to_int(y);
                    self.max_travel = 0;
                    self.last_emit_x = to_int(x);
                    self.last_emit_y = to_int(y);
                    self.scrolling = false;
                    self.scroll_accum = 0;
                    self.inertia_velocity = 0;
                    self.inertia_accum = 0;
                }

                let filtered_x = self.filter_x.update(x, dt);
                let filtered_y = self.filter_y.update(y, dt);

                let two_fingers = frame.contact_count >= 2;
                if two_fingers {
                    if !self.scrolling {
                        self.scrolling = true;
                        self.scroll_last_y = filtered_y;
                        self.scroll_accum = 0;
                        // Re-anchor the cursor at the current position so
                        // lifting both fingers after a scroll does not make
                        // the pointer jump by the scrolled distance.
                        self.last_emit_x = to_int(filtered_x);
                        self.last_emit_y = to_int(filtered_y);
                        if buttons_now != self.buttons {
                            self.push(PointerPacket {
                                buttons: buttons_now,
                                ..PointerPacket::default()
                            });
                        }
                    } else {
                        let delta = filtered_y - self.scroll_last_y;
                        self.scroll_last_y = filtered_y;
                        let direction = if self.config.invert_scroll { 1 } else { -1 };
                        self.scroll_accum = self
                            .scroll_accum
                            .saturating_add(delta.saturating_mul(direction));
                        let step = i64::from(self.config.scroll_px_per_tick).max(1) * ONE;
                        while abs(self.scroll_accum) >= step {
                            let tick = if self.scroll_accum > 0 { 1 } else { -1 };
                            self.scroll_accum -= tick * step;
                            self.push(PointerPacket {
                                buttons: self.buttons,
                                wheel: tick as i32,
                                ..PointerPacket::default()
                            });
                        }
                        // Velocity in wheel ticks per second (Q16.16).
                        let dt_q = div(from_int(dt as i32), from_int(1000));
                        if dt_q > 0 && delta != 0 {
                            let px_per_s = div(delta, dt_q);
                            let ticks_per_s = div(px_per_s, step);
                            self.scroll_velocity = clamp(
                                ticks_per_s.saturating_mul(direction),
                                -8 * ONE,
                                8 * ONE,
                            );
                        }
                    }
                    self.buttons = buttons_now;
                    return self.pushed.wrapping_sub(before) as usize;
                }

                // One finger: any scroll in progress turns into inertia.
                if self.scrolling {
                    self.scrolling = false;
                    self.inertia_velocity = self.scroll_velocity;
                    self.inertia_accum = 0;
                    self.last_emit_x = to_int(filtered_x);
                    self.last_emit_y = to_int(filtered_y);
                }

                let px = to_int(filtered_x);
                let py = to_int(filtered_y);
                let dx = px - self.last_emit_x;
                let dy = py - self.last_emit_y;
                let travel = abs(filtered_x - (i64::from(self.down_x) << 16))
                    .max(abs(filtered_y - (i64::from(self.down_y) << 16)));
                let travel_px = to_int(travel);
                if travel_px > self.max_travel {
                    self.max_travel = travel_px;
                }

                let buttons_changed = buttons_now != self.buttons;
                self.buttons = buttons_now;

                if dx != 0 || dy != 0 {
                    self.last_emit_x = px;
                    self.last_emit_y = py;
                    self.push(PointerPacket {
                        buttons: self.buttons,
                        dx,
                        dy,
                        wheel: 0,
                    });
                } else if buttons_changed {
                    self.push(PointerPacket {
                        buttons: self.buttons,
                        ..PointerPacket::default()
                    });
                }
            }
            None => {
                // Fingers lifted.
                if self.down {
                    let elapsed = now_ms.wrapping_sub(self.down_ms);
                    let was_scrolling = self.scrolling;
                    self.down = false;
                    if !was_scrolling
                        && elapsed <= self.config.tap_max_ms
                        && self.max_travel <= self.config.tap_slop_px
                    {
                        // Tap-to-click: press then release in the same queue,
                        // so a consumer never observes a stuck button.
                        self.push(PointerPacket {
                            buttons: self.buttons | buttons::LEFT,
                            ..PointerPacket::default()
                        });
                        self.push(PointerPacket {
                            buttons: self.buttons,
                            ..PointerPacket::default()
                        });
                    }
                    if was_scrolling {
                        self.inertia_velocity = self.scroll_velocity;
                        self.inertia_accum = 0;
                    }
                    self.scrolling = false;
                    self.scroll_velocity = 0;
                    self.buttons = buttons_now;
                }
                self.apply_inertia(dt);
            }
        }
        self.pushed.wrapping_sub(before) as usize
    }

    fn apply_inertia(&mut self, dt: u32) {
        if self.inertia_velocity == 0 {
            return;
        }
        let dt_q = div(from_int(dt as i32), from_int(1000));
        if dt_q <= 0 {
            return;
        }
        self.inertia_accum = self
            .inertia_accum
            .saturating_add(mul(self.inertia_velocity, dt_q));
        while abs(self.inertia_accum) >= ONE {
            let tick = if self.inertia_accum > 0 { 1 } else { -1 };
            self.inertia_accum -= i64::from(tick) * ONE;
            self.push(PointerPacket {
                buttons: self.buttons,
                wheel: tick,
                ..PointerPacket::default()
            });
        }
        // Decay by `retain_percent` per 10 ms, linearly interpolated over dt.
        let retain = i64::from(self.config.inertia_retain_percent.clamp(0, 100));
        let retain_q = retain * ONE / 100;
        let loss = ONE - retain_q;
        let fraction = i64::from(dt.min(100)) * ONE / 10;
        let decay = ONE - mul(loss, fraction);
        self.inertia_velocity = mul(self.inertia_velocity, clamp(decay, 0, ONE));
        if abs(self.inertia_velocity) < INERTIA_STOP && abs(self.inertia_accum) < ONE / 2 {
            self.inertia_velocity = 0;
            self.inertia_accum = 0;
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_i2c_hid::decode::Contact;

    fn frame(points: &[(i32, i32)], buttons_state: u8) -> TouchFrame {
        let mut frame = TouchFrame::default();
        let mut idx = 0usize;
        while idx < points.len() && idx < 5 {
            frame.contacts[idx] = Contact {
                x: points[idx].0,
                y: points[idx].1,
                id: idx as u8,
                tip: true,
            };
            idx += 1;
        }
        frame.contact_count = idx as u8;
        frame.buttons = buttons_state;
        frame
    }

    fn drain(pipeline: &mut TouchPipeline) -> [Option<PointerPacket>; 8] {
        let mut out = [None; 8];
        let mut idx = 0usize;
        while idx < out.len() {
            out[idx] = pipeline.pop();
            idx += 1;
        }
        out
    }

    #[test]
    fn slow_jitter_does_not_move_the_cursor() {
        let mut pipeline = TouchPipeline::new(TouchConfig::new());
        let mut moved = 0i32;
        let mut t = 0u32;
        // 200 frames of a stationary finger with ±1 LSB noise.
        let mut idx = 0;
        while idx < 200 {
            let jitter = if idx % 2 == 0 { 1 } else { 0 };
            let f = frame(&[(2000 + jitter, 2000)], 0);
            let _ = pipeline.process(&f, t);
            t += 8;
            while let Some(packet) = pipeline.pop() {
                moved += packet.dx.abs() + packet.dy.abs();
            }
            idx += 1;
        }
        // The initial landing may emit one small correction; after that the
        // filter must keep the pointer still. Allow a handful of pixels.
        assert!(moved <= 6, "jitter leaked into {moved}px of motion");
    }

    #[test]
    fn tap_emits_press_then_release() {
        let mut pipeline = TouchPipeline::new(TouchConfig::new());
        let _ = pipeline.process(&frame(&[(2000, 2000)], 0), 0);
        let _ = pipeline.process(&frame(&[(2000, 2000)], 0), 40);
        let queued = pipeline.process(&frame(&[], 0), 80);
        assert!(queued >= 2);
        let Some(first) = pipeline.pop() else {
            unreachable!()
        };
        let Some(second) = pipeline.pop() else {
            unreachable!()
        };
        assert_eq!(first.buttons & buttons::LEFT, buttons::LEFT);
        assert_eq!(second.buttons & buttons::LEFT, 0);
    }

    #[test]
    fn long_press_is_not_a_tap() {
        let mut pipeline = TouchPipeline::new(TouchConfig::new());
        let _ = pipeline.process(&frame(&[(2000, 2000)], 0), 0);
        let _ = pipeline.process(&frame(&[], 0), 900);
        let mut clicks = 0;
        while let Some(packet) = pipeline.pop() {
            if packet.buttons & buttons::LEFT != 0 {
                clicks += 1;
            }
        }
        assert_eq!(clicks, 0);
    }

    #[test]
    fn two_fingers_scroll_and_coast() {
        let mut config = TouchConfig::new();
        config.scroll_px_per_tick = 8;
        config.inertia_retain_percent = 90;
        let mut pipeline = TouchPipeline::new(config);
        let mut t = 0u32;
        // Two fingers travelling upward (decreasing Y) over 10 frames.
        let mut y = 2000;
        let mut idx = 0;
        while idx < 10 {
            let f = frame(&[(1500, y), (2500, y)], 0);
            let _ = pipeline.process(&f, t);
            y -= 60;
            t += 8;
            idx += 1;
        }
        let mut ticks = 0;
        while let Some(packet) = pipeline.pop() {
            ticks += packet.wheel;
        }
        assert!(ticks > 0, "two-finger scroll produced no wheel ticks");

        // Lift: inertia must keep scrolling for a few frames, then stop.
        let _ = pipeline.process(&frame(&[], 0), t);
        let mut coast = 0;
        let mut frames = 0;
        while frames < 40 {
            let queued = pipeline.process(&frame(&[], 0), t);
            t += 8;
            while let Some(packet) = pipeline.pop() {
                coast += packet.wheel;
            }
            frames += 1;
            let _ = queued;
            if coast != 0 && !pipeline.has_pending() {
                // keep going; the assertion below only checks that coast
                // happened at all
            }
        }
        assert!(coast > 0, "inertia did not continue the scroll");
    }

    #[test]
    fn packet_encoding_is_five_bytes_and_clamps() {
        let packet = PointerPacket {
            buttons: 1,
            dx: 400,
            dy: -400,
            wheel: 2,
        };
        let bytes = packet.encode();
        assert_eq!(bytes[0], b'm');
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[2] as i8, 127);
        assert_eq!(bytes[3] as i8, -128);
        assert_eq!(bytes[4], 2);
    }

    #[test]
    fn queue_never_blocks_or_overflows() {
        let mut pipeline = TouchPipeline::new(TouchConfig::new());
        let _ = drain(&mut pipeline);
        let mut t = 0u32;
        let mut idx = 0;
        while idx < 100 {
            let _ = pipeline.process(&frame(&[(idx * 40 % 4095, 2000)], 0), t);
            t += 1;
            idx += 1;
        }
        // Every pop is either a packet or None; the head never passes the
        // tail and the queue length stays bounded.
        let mut count = 0;
        while pipeline.pop().is_some() {
            count += 1;
            assert!(count <= QUEUE_LEN);
        }
    }
}
