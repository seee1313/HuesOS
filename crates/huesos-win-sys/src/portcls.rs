//! Phase 6: `portcls.sys` / `ks.sys` audio class-stack shim core.
//!
//! Clean-room model of the Windows audio class stack's contract, in
//! the same whole-buffer style as the NDIS shim (`NdisSendFrame`):
//! a miniport registers a subdevice with a committed WAVEFORMAT-like
//! descriptor, drives the KS pin state machine
//! (`STOP → PAUSE → RUN`), streams interleaved PCM frames, and sets
//! volume/mute. The shim owns the policy/state; PCM bytes go to an
//! [`AudioFrameSink`] — in the guest that is the HARB SPSC ring VMO
//! shared with `audio-service`, so a vendor `.sys` never touches the
//! mixer directly and a wedged pin cannot stall the audio service.
//!
//! Accepted format commits and volume changes are journaled by the
//! caller through `record_class_op` (`AudioCommitFormat` /
//! `AudioSetVolume`), so ShadowProxy replay recreates the pin's
//! configuration on a fresh host after a crash.

use huesos_pe::sys_abi::{STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};

/// KS pin states.
pub const KSSTATE_STOP: u32 = 0;
pub const KSSTATE_PAUSE: u32 = 1;
pub const KSSTATE_RUN: u32 = 2;
pub const KSSTATE_ACQUIRE: u32 = 3;

/// `STATUS_INVALID_DEVICE_STATE` (0xC0000184) — pin used from the
/// wrong KS state (streaming while STOPped, RUN before PAUSE, …).
pub const STATUS_PORTCLS_INVALID_STATE: i32 = 0xC000_0184u32 as i32;
/// `STATUS_INVALID_DEVICE_REQUEST` (0xC0000010) — no subdevice
/// registered for the operation.
pub const STATUS_PORTCLS_NO_SUBDEVICE: i32 = 0xC000_0010u32 as i32;

/// Supported PCM bit depths for a committed format.
pub const SUPPORTED_BITS: [u8; 4] = [8, 16, 24, 32];
/// Sample-rate bounds the class stack accepts (mirrors the
/// audio-service client's clamp window).
pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
pub const MAX_SAMPLE_RATE_HZ: u32 = 96_000;

/// A validated WAVEFORMATEX-subset descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveFormat {
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub bits_per_sample: u8,
    /// Valid bits within each sample (<= bits_per_sample; 0 = all).
    pub valid_bits: u8,
}

impl WaveFormat {
    /// Validate against the class-stack support window.
    pub fn validate(&self) -> Result<(), i32> {
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&self.sample_rate_hz) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.channels == 0 || self.channels > 2 {
            // The HARB mixer is stereo; upmix of >2ch belongs to a
            // future channel-mask policy, not silent truncation.
            return Err(STATUS_NOT_SUPPORTED);
        }
        if !SUPPORTED_BITS.contains(&self.bits_per_sample) {
            return Err(STATUS_NOT_SUPPORTED);
        }
        if self.valid_bits != 0 && self.valid_bits > self.bits_per_sample {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    /// Bytes per frame (all channels, whole samples).
    pub fn frame_bytes(&self) -> usize {
        usize::from(self.channels) * (usize::from(self.bits_per_sample) / 8)
    }
}

/// Registration descriptor handed over by `PcRegisterSubdevice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubdeviceDesc {
    pub pin_id: u32,
    pub format: WaveFormat,
}

/// PCM sink behind the pin: the guest binds this to the HARB ring
/// VMO; tests bind a counting fake.
pub trait AudioFrameSink {
    /// Push interleaved stereo `i16` samples; returns frames consumed
    /// (may be fewer than offered when the ring is nearly full).
    fn push_stereo(&mut self, samples: &[i16]) -> usize;
    /// Flush/reset device-side buffering (KSSTATE_STOP).
    fn flush(&mut self) {}
}

/// Counting sink for loopback/no-ring configurations.
#[derive(Debug, Default)]
pub struct NullSink {
    pub frames: u64,
    pub flushes: u64,
}

impl AudioFrameSink for NullSink {
    fn push_stereo(&mut self, samples: &[i16]) -> usize {
        let frames = samples.len() / 2;
        self.frames = self.frames.saturating_add(frames as u64);
        frames
    }
    fn flush(&mut self) {
        self.flushes = self.flushes.saturating_add(1);
    }
}

/// The portcls pin state machine for one registered subdevice.
#[derive(Debug)]
pub struct PortClsState<S: AudioFrameSink> {
    subdevice: Option<SubdeviceDesc>,
    state: u32,
    volume_pct_x10: u32,
    mute: bool,
    frames_pushed: u64,
    frames_dropped: u64,
    sink: S,
}

impl<S: AudioFrameSink> PortClsState<S> {
    pub fn new(sink: S) -> Self {
        Self {
            subdevice: None,
            state: KSSTATE_STOP,
            volume_pct_x10: 1000,
            mute: false,
            frames_pushed: 0,
            frames_dropped: 0,
            sink,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Swap the frame sink (guest binds the HARB ring once mapped;
    /// counters/state are preserved across the swap).
    pub fn replace_sink(&mut self, sink: S) {
        self.sink = sink;
    }
    pub fn state(&self) -> u32 {
        self.state
    }
    pub fn subdevice(&self) -> Option<&SubdeviceDesc> {
        self.subdevice.as_ref()
    }
    pub fn format(&self) -> Option<WaveFormat> {
        self.subdevice.map(|d| d.format)
    }
    pub fn volume_pct_x10(&self) -> u32 {
        self.volume_pct_x10
    }
    pub fn mute(&self) -> bool {
        self.mute
    }
    pub fn frames_pushed(&self) -> u64 {
        self.frames_pushed
    }
    pub fn frames_dropped(&self) -> u64 {
        self.frames_dropped
    }
    pub fn is_registered(&self) -> bool {
        self.subdevice.is_some()
    }

    /// `PcRegisterSubdevice`: commit the pin's format. Registering
    /// while RUN rejects the pin is busy; re-registering in STOP
    /// replaces the descriptor (format renegotiation point).
    pub fn register_subdevice(&mut self, desc: SubdeviceDesc) -> Result<(), i32> {
        desc.format.validate()?;
        if self.state == KSSTATE_RUN {
            return Err(STATUS_PORTCLS_INVALID_STATE);
        }
        self.subdevice = Some(desc);
        self.state = KSSTATE_STOP;
        Ok(())
    }

    /// `PcUnregisterSubdevice` (shim name): drop the registration.
    /// Streaming must already be STOPped.
    pub fn unregister_subdevice(&mut self) -> Result<(), i32> {
        if self.state == KSSTATE_RUN {
            return Err(STATUS_PORTCLS_INVALID_STATE);
        }
        self.subdevice = None;
        self.state = KSSTATE_STOP;
        Ok(())
    }

    /// KS pin state transition. Legal edges: STOP→PAUSE→RUN,
    /// RUN→PAUSE→STOP, any→ACQUIRE→STOP. STOP flushes the sink.
    pub fn set_state(&mut self, next: u32) -> Result<(), i32> {
        if self.subdevice.is_none() {
            return Err(STATUS_PORTCLS_NO_SUBDEVICE);
        }
        let legal = matches!(
            (self.state, next),
            (KSSTATE_STOP, KSSTATE_PAUSE)
                | (KSSTATE_PAUSE, KSSTATE_RUN)
                | (KSSTATE_RUN, KSSTATE_PAUSE)
                | (KSSTATE_PAUSE, KSSTATE_STOP)
                | (KSSTATE_RUN, KSSTATE_STOP)
                | (KSSTATE_STOP, KSSTATE_ACQUIRE)
                | (KSSTATE_ACQUIRE, KSSTATE_STOP)
                | (KSSTATE_PAUSE, KSSTATE_ACQUIRE)
        ) || next == self.state;
        if !legal {
            return Err(STATUS_PORTCLS_INVALID_STATE);
        }
        self.state = next;
        if next == KSSTATE_STOP {
            self.sink.flush();
        }
        Ok(())
    }

    /// Stream interleaved PCM `samples` (width = committed bits;
    /// 16-bit samples are the supported guest ABI today — the shim
    /// validates width against the format and rejects mismatches).
    /// Only legal in RUN. Mono input is duplicated to stereo by the
    /// sink adapter here (class-stack convention: pins deliver
    /// channel-interleaved frames in the committed channel count;
    /// the HARB ring is stereo-only).
    ///
    /// Returns frames consumed (>= 0) or a negative NTSTATUS.
    pub fn write_pcm(&mut self, samples: &[i16]) -> Result<usize, i32> {
        let desc = self.subdevice.ok_or(STATUS_PORTCLS_NO_SUBDEVICE)?;
        if self.state != KSSTATE_RUN {
            return Err(STATUS_PORTCLS_INVALID_STATE);
        }
        if desc.format.bits_per_sample != 16 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let offered = samples.len() / usize::from(desc.format.channels).max(1);
        if offered == 0 {
            return Ok(0);
        }
        // Normalize to stereo for the sink.
        let mut stereo: alloc::vec::Vec<i16> = alloc::vec::Vec::with_capacity(offered * 2);
        if desc.format.channels == 1 {
            for &s in &samples[..offered] {
                stereo.push(s);
                stereo.push(s);
            }
        } else {
            stereo.extend_from_slice(&samples[..offered * 2]);
        }
        let consumed = self.sink.push_stereo(&stereo);
        self.frames_pushed = self.frames_pushed.saturating_add(consumed as u64);
        self.frames_dropped = self
            .frames_dropped
            .saturating_add((offered - consumed) as u64);
        Ok(consumed)
    }

    /// Volume/mute property set (`KSPROPERTY_AUDIO_VOLUMELEVEL`
    /// semantics, percent×10 in `0..=1000`).
    pub fn set_volume(&mut self, volume_pct_x10: u32, mute: bool) -> Result<(), i32> {
        if self.subdevice.is_none() {
            return Err(STATUS_PORTCLS_NO_SUBDEVICE);
        }
        if volume_pct_x10 > 1000 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.volume_pct_x10 = volume_pct_x10;
        self.mute = mute;
        Ok(())
    }

    /// Property-support bitmask for the pin (support query):
    /// bit0 format, bit1 state, bit2 volume, bit3 streaming.
    pub fn property_support(&self) -> u32 {
        if self.subdevice.is_some() {
            0b1111
        } else {
            0
        }
    }
}

/// Convenience alias: the loopback-sink state used without a ring.
pub type LoopbackPortCls = PortClsState<NullSink>;

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt48000() -> WaveFormat {
        WaveFormat {
            sample_rate_hz: 48_000,
            channels: 2,
            bits_per_sample: 16,
            valid_bits: 0,
        }
    }

    fn registered() -> LoopbackPortCls {
        let mut pc = PortClsState::new(NullSink::default());
        assert_eq!(
            pc.register_subdevice(SubdeviceDesc {
                pin_id: 0,
                format: fmt48000(),
            }),
            Ok(())
        );
        pc
    }

    #[test]
    fn format_validation_window() {
        assert!(fmt48000().validate().is_ok());
        let mut bad = fmt48000();
        bad.sample_rate_hz = 100;
        assert_eq!(bad.validate(), Err(STATUS_INVALID_PARAMETER));
        bad = fmt48000();
        bad.channels = 6;
        assert_eq!(bad.validate(), Err(STATUS_NOT_SUPPORTED));
        bad = fmt48000();
        bad.bits_per_sample = 12;
        assert_eq!(bad.validate(), Err(STATUS_NOT_SUPPORTED));
        bad = fmt48000();
        bad.valid_bits = 24;
        assert_eq!(bad.validate(), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn ks_state_machine_edges() {
        let mut pc = registered();
        // RUN from STOP is illegal (must pass PAUSE).
        assert_eq!(pc.set_state(KSSTATE_RUN), Err(STATUS_PORTCLS_INVALID_STATE));
        assert_eq!(pc.set_state(KSSTATE_PAUSE), Ok(()));
        assert_eq!(pc.set_state(KSSTATE_RUN), Ok(()));
        assert_eq!(pc.state(), KSSTATE_RUN);
        assert_eq!(pc.set_state(KSSTATE_STOP), Ok(()));
        assert_eq!(pc.sink().flushes, 1);
    }

    #[test]
    fn streaming_requires_run_and_counts_frames() {
        let mut pc = registered();
        let samples = [100i16, -100, 200, -200];
        assert_eq!(
            pc.write_pcm(&samples),
            Err(STATUS_PORTCLS_INVALID_STATE)
        );
        assert_eq!(pc.set_state(KSSTATE_PAUSE), Ok(()));
        assert_eq!(pc.set_state(KSSTATE_RUN), Ok(()));
        assert_eq!(pc.write_pcm(&samples), Ok(2));
        assert_eq!(pc.frames_pushed(), 2);
        assert_eq!(pc.frames_dropped(), 0);
        assert_eq!(pc.sink().frames, 2);
    }

    #[test]
    fn mono_upmix_duplicates_channels() {
        let mut pc = PortClsState::new(NullSink::default());
        assert_eq!(
            pc.register_subdevice(SubdeviceDesc {
                pin_id: 1,
                format: WaveFormat {
                    sample_rate_hz: 44_100,
                    channels: 1,
                    bits_per_sample: 16,
                    valid_bits: 16,
                },
            }),
            Ok(())
        );
        assert_eq!(pc.set_state(KSSTATE_PAUSE), Ok(()));
        assert_eq!(pc.set_state(KSSTATE_RUN), Ok(()));
        assert_eq!(pc.write_pcm(&[7i16, 8, 9]), Ok(3));
        assert_eq!(pc.sink().frames, 3);
    }

    #[test]
    fn unregistered_ops_reject() {
        let mut pc = PortClsState::new(NullSink::default());
        assert_eq!(
            pc.set_state(KSSTATE_PAUSE),
            Err(STATUS_PORTCLS_NO_SUBDEVICE)
        );
        assert_eq!(
            pc.write_pcm(&[1, 2]),
            Err(STATUS_PORTCLS_NO_SUBDEVICE)
        );
        assert_eq!(pc.set_volume(500, false), Err(STATUS_PORTCLS_NO_SUBDEVICE));
        assert_eq!(pc.property_support(), 0);
    }

    #[test]
    fn volume_bounds_and_support_bits() {
        let mut pc = registered();
        assert_eq!(pc.set_volume(1001, false), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(pc.set_volume(800, true), Ok(()));
        assert_eq!(pc.volume_pct_x10(), 800);
        assert!(pc.mute());
        assert_eq!(pc.property_support(), 0b1111);
    }

    #[test]
    fn register_while_running_rejected() {
        let mut pc = registered();
        assert_eq!(pc.set_state(KSSTATE_PAUSE), Ok(()));
        assert_eq!(pc.set_state(KSSTATE_RUN), Ok(()));
        assert_eq!(
            pc.register_subdevice(SubdeviceDesc {
                pin_id: 0,
                format: fmt48000(),
            }),
            Err(STATUS_PORTCLS_INVALID_STATE)
        );
        assert_eq!(
            pc.unregister_subdevice(),
            Err(STATUS_PORTCLS_INVALID_STATE)
        );
    }
}
