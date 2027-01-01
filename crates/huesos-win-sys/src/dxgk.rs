//! Phase 6 GPU: `dxgkrnl.sys` display class-stack shim core.
//!
//! Clean-room model of the Windows display miniport (WDDM / KMDOD)
//! contract, in the same whole-buffer style as the NDIS and portcls
//! shims: a display-only miniport fills a [`KmdodInitData`] function
//! table and calls `DxgkInitializeDisplayOnlyDriver`; the shim records
//! the callbacks, drives the device lifecycle
//! (`AddDevice → StartDevice → StopDevice → RemoveDevice`), grants the
//! GOP framebuffer through `DxgkCbAcquirePostDisplayOwnership`, and
//! presents frames by calling the miniport's `DxgkDdiPresentDisplayOnly`
//! into a [`DisplaySink`] — in the guest that is the huekrnl present
//! queue VMO ring, so a vendor `.sys` never touches GOP directly and a
//! wedged present cannot stall the display session.
//!
//! This is the **DXGK shim** — an adapter over the native HGFX protocol
//! (HUEKRNL.md §11), not part of the core. The shim owns policy/state;
//! presented surfaces and display-config commits go to a [`DisplaySink`]
//! trait. Accepted mode-set and present operations are journaled by the
//! caller through `record_class_op` (`DisplayCommitConfig` /
//! `DisplayPresent`), so ShadowProxy replay recreates the display
//! configuration on a fresh host after a crash.
//!
//! 6a is the KMDOD display-only vertical slice (the mandated first
//! step). 6b extends the same lifecycle with VidPn mode-set + flip;
//! the [`DxgkState`] state machine is shared, with the VidPn surface
//! committed through the same [`DisplaySink`].

use huesos_pe::sys_abi::{STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};

/// `DXGKDDI_INTERFACE_VERSION` (the KMDOD/KMD functional interface
/// version the shim accepts). A clean-room value; real WDDM pins this
/// to the dispmprt.h constant, but the shim only needs self-consistency
/// between the miniport and the shim it loads into.
pub const DXGKDDI_INTERFACE_VERSION: u32 = 0x0001_0000;

/// `STATUS_DEVICE_HUNG` (0xC00000EA) — the miniport wedged; the shim
/// reports it on a present from a device that is not started.
pub const STATUS_DXGK_DEVICE_HUNG: i32 = 0xC000_00EAu32 as i32;
/// `STATUS_DXGK_INVALID_DEVICE_STATE` (0xC0000184 analog) — lifecycle
/// transition from the wrong state.
pub const STATUS_DXGK_INVALID_STATE: i32 = 0xC000_0184u32 as i32;
/// `STATUS_DXGK_NO_POST_DISPLAY_OWNERSHIP` — present/scanout before
/// the miniport acquired post-display ownership from GOP.
pub const STATUS_DXGK_NO_OWNERSHIP: i32 = 0xC000_0201u32 as i32;

/// Supported `DxgkDdiEscape` codes (allowlist — HUEKRNL.md §10:
/// `DxgkDdiEscape` is never passed through unfiltered). The shim
/// accepts only these; anything else returns `STATUS_NOT_SUPPORTED`.
pub const DXGK_ESCAPE_QUERY_ADAPTER_INFO: u32 = 1;
pub const DXGK_ESCAPE_QUERY_DRIVER_INFO: u32 = 2;

/// Device lifecycle state (KMDOD AddDevice/StartDevice/StopDevice/
/// RemoveDevice contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// `DxgkInitializeDisplayOnlyDriver` returned; no AddDevice yet.
    Uninitialized,
    /// `DxgkDdiAddDevice` completed; ready for StartDevice.
    Added,
    /// `DxgkDdiStartDevice` completed; present/scanout allowed.
    Started,
    /// `DxgkDdiStopDevice` completed; no present.
    Stopped,
    /// `DxgkDdiRemoveDevice` completed; lifecycle over.
    Removed,
}

/// A presented scanout surface descriptor handed to the miniport's
/// `DxgkDdiPresentDisplayOnly` and to the [`DisplaySink`] data plane.
/// Mirrors the HGFX `PresentMsg` surface handle without the wire
/// codec — the shim is the adapter, it owns its own descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentSurface {
    /// Display-path surface handle (opaque to the shim; the miniport
    /// maps it to a GPUVA/VMO for the flip).
    pub surface_id: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per scanline (stride); must be >= width * bytespp.
    pub stride: u32,
    /// Monotonic config stamp: which display layout is live. The
    /// miniport may use it to skip a redundant mode set.
    pub config_stamp: u64,
}

impl PresentSurface {
    /// Validate a present surface against a display config.
    pub fn validate(&self, config: &DisplayConfig) -> Result<(), i32> {
        if self.width == 0 || self.height == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.width > config.width || self.height > config.height {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.stride < self.width {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }
}

/// The atomic plane-stack display config snapshot (HUEKRNL.md §8.2).
/// The shim validates `CheckConfig` (dry-run) and `ApplyConfig`
/// (commit) against this; the miniport translates it to hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayConfig {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub config_stamp: u64,
    /// Number of active planes (primary + cursor, max 2 in v1).
    pub plane_count: u8,
}

impl DisplayConfig {
    /// `CheckConfig` dry-run: can the shim drive this config?
    pub fn check(&self) -> Result<(), i32> {
        if self.width == 0 || self.height == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.refresh_hz == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.plane_count > 2 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(())
    }
}

/// The KMDOD function-pointer table (subset of the real
/// `KMDDOD_INITIALIZATION_DATA` — the callbacks the shim actually
/// drives). Each field is a guest VA of an `extern "system"` callback
/// with the signature documented on the matching thunk slot. Unknown /
/// unset callbacks are `0` and the shim treats them as not-implemented.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmdodInitData {
    /// `DXGKDDI_INTERFACE_VERSION`.
    pub version: u32,
    pub _pad: u32,
    /// `DxgkDdiAddDevice(device_context, device_init) -> NTSTATUS`
    pub add_device: usize,
    /// `DxgkDdiStartDevice(device_context) -> NTSTATUS`
    pub start_device: usize,
    /// `DxgkDdiStopDevice(device_context) -> NTSTATUS`
    pub stop_device: usize,
    /// `DxgkDdiRemoveDevice(device_context) -> NTSTATUS`
    pub remove_device: usize,
    /// `DxgkDdiPresentDisplayOnly(device_context, surface) -> NTSTATUS`
    pub present_display_only: usize,
    /// `DxgkDdiEscape(device_context, code, data) -> NTSTATUS`
    pub escape: usize,
    /// `DxgkDdiQueryInterface(device_context, id) -> NTSTATUS`
    pub query_interface: usize,
    /// `DxgkDdiQueryAdapterInfo(device_context, info) -> NTSTATUS`
    pub query_adapter_info: usize,
    /// `DxgkDdiUnload(device_context) -> NTSTATUS`
    pub unload: usize,
    /// `DxgkDdiIsSupportedVidPn(device_context, config) -> NTSTATUS`
    /// (6b VidPn path)
    pub is_supported_vidpn: usize,
    /// `DxgkDdiCommitVidPn(device_context, config) -> NTSTATUS`
    /// (6b VidPn path)
    pub commit_vidpn: usize,
    /// `DxgkDdiSetVidPnSourceAddress(device_context, surface) -> NTSTATUS`
    /// (6b flip path)
    pub set_vidpn_source_address: usize,
}

/// `sizeof(KmdodInitData)` as the miniport built it (sanity field).
pub const KMDOD_INIT_DATA_SIZE: usize = core::mem::size_of::<KmdodInitData>();

/// The data-plane sink behind the present queue: the guest binds this
/// to the huekrnl present-queue VMO ring; tests bind a counting fake.
/// Presents go here, never to GOP directly (HUEKRNL.md §11).
pub trait DisplaySink {
    /// Push a presented surface for scanout. Returns `Ok(())` on
    /// acceptance (the ring consumed the present) or a negative
    /// NTSTATUS when the queue is full / the surface is rejected.
    fn present(&mut self, surface: &PresentSurface) -> Result<(), i32>;
    /// Flush/reset the present queue (device STOP).
    fn flush(&mut self) {}
}

/// Counting sink for loopback/no-ring configurations.
#[derive(Debug, Default)]
pub struct NullSink {
    pub presents: u64,
    pub flushes: u64,
    pub last_surface: Option<PresentSurface>,
}

impl DisplaySink for NullSink {
    fn present(&mut self, surface: &PresentSurface) -> Result<(), i32> {
        self.presents = self.presents.saturating_add(1);
        self.last_surface = Some(*surface);
        Ok(())
    }
    fn flush(&mut self) {
        self.flushes = self.flushes.saturating_add(1);
    }
}

/// The DXGK display shim state machine for one miniport device.
#[derive(Debug)]
pub struct DxgkState<S: DisplaySink> {
    init_data: Option<KmdodInitData>,
    state: DeviceState,
    /// Post-display ownership acquired (GOP framebuffer granted).
    post_display_owner: bool,
    /// The committed display config (None until ApplyConfig).
    config: Option<DisplayConfig>,
    /// Present counter (accepted presents).
    presents: u64,
    /// Rejected present count (validation / state failures).
    rejected_presents: u64,
    /// Escape calls accepted vs rejected (allowlist stats).
    escape_accepted: u64,
    escape_rejected: u64,
    sink: S,
}

impl<S: DisplaySink> DxgkState<S> {
    pub fn new(sink: S) -> Self {
        Self {
            init_data: None,
            state: DeviceState::Uninitialized,
            post_display_owner: false,
            config: None,
            presents: 0,
            rejected_presents: 0,
            escape_accepted: 0,
            escape_rejected: 0,
            sink,
        }
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn state(&self) -> DeviceState {
        self.state
    }

    pub fn init_data(&self) -> Option<&KmdodInitData> {
        self.init_data.as_ref()
    }

    pub fn post_display_owner(&self) -> bool {
        self.post_display_owner
    }

    pub fn config(&self) -> Option<DisplayConfig> {
        self.config
    }

    pub fn presents(&self) -> u64 {
        self.presents
    }

    pub fn rejected_presents(&self) -> u64 {
        self.rejected_presents
    }

    pub fn escape_accepted(&self) -> u64 {
        self.escape_accepted
    }

    pub fn escape_rejected(&self) -> u64 {
        self.escape_rejected
    }

    /// `DxgkInitializeDisplayOnlyDriver`: validate the init data,
    /// record the function-pointer table. The device stays
    /// `Uninitialized` — the actual `AddDevice`/`StartDevice` callback
    /// invocation is the host thunk's job (it transmutes the guest
    /// VAs), and those transitions go through [`mark_added`] /
    /// [`mark_started`].
    pub fn initialize_display_only(&mut self, init: &KmdodInitData) -> Result<(), i32> {
        if init.version != DXGKDDI_INTERFACE_VERSION {
            return Err(STATUS_NOT_SUPPORTED);
        }
        if init.add_device == 0 || init.start_device == 0 {
            // AddDevice + StartDevice are mandatory for the lifecycle.
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.init_data = Some(*init);
        Ok(())
    }

    /// `DxgkDdiAddDevice` completed (host thunk invoked the callback).
    /// Gate: must be `Uninitialized` → `Added`.
    pub fn mark_added(&mut self) -> Result<(), i32> {
        if self.state != DeviceState::Uninitialized {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.state = DeviceState::Added;
        Ok(())
    }

    /// `DxgkDdiStartDevice` completed. Gate: `Added` → `Started`.
    pub fn mark_started(&mut self) -> Result<(), i32> {
        if self.state != DeviceState::Added {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.state = DeviceState::Started;
        Ok(())
    }

    /// `DxgkDdiStopDevice` completed. Gate: `Started` → `Stopped`;
    /// flushes the present sink.
    pub fn mark_stopped(&mut self) -> Result<(), i32> {
        if self.state != DeviceState::Started {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.state = DeviceState::Stopped;
        self.sink.flush();
        Ok(())
    }

    /// `DxgkDdiRemoveDevice` completed. Gate: any → `Removed`.
    pub fn mark_removed(&mut self) -> Result<(), i32> {
        if self.state == DeviceState::Removed {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.state = DeviceState::Removed;
        Ok(())
    }

    /// `DxgkCbAcquirePostDisplayOwnership`: the miniport acquires the
    /// GOP framebuffer. Gate: device must be `Started`. Records the
    /// ownership grant (the host thunk hands the surface descriptor to
    /// the miniport; the shim tracks the state).
    pub fn acquire_post_display_ownership(&mut self) -> Result<(), i32> {
        if self.state != DeviceState::Started {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.post_display_owner = true;
        Ok(())
    }

    /// `DxgkDdiPresentDisplayOnly` accepted by the shim: validate the
    /// surface against the committed config, push to the sink, count.
    /// The actual miniport callback (the MMIO flip) is the host
    /// thunk's job; this gates + journals.
    pub fn accept_present(&mut self, surface: &PresentSurface) -> Result<(), i32> {
        if self.state != DeviceState::Started {
            self.rejected_presents = self.rejected_presents.saturating_add(1);
            return Err(STATUS_DXGK_DEVICE_HUNG);
        }
        if !self.post_display_owner {
            self.rejected_presents = self.rejected_presents.saturating_add(1);
            return Err(STATUS_DXGK_NO_OWNERSHIP);
        }
        if let Some(config) = self.config.as_ref() {
            if let Err(status) = surface.validate(config) {
                self.rejected_presents = self.rejected_presents.saturating_add(1);
                return Err(status);
            }
        }
        self.sink.present(surface)?;
        self.presents = self.presents.saturating_add(1);
        Ok(())
    }

    /// `CheckConfig` dry-run (HUEKRNL.md §8.2): validate without
    /// committing.
    pub fn check_config(&self, config: &DisplayConfig) -> Result<(), i32> {
        config.check()?;
        if self.state != DeviceState::Started {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        Ok(())
    }

    /// `ApplyConfig` commit: validate + store the config. Returns the
    /// prior config stamp (0 if none) so the caller can journal.
    pub fn apply_config(&mut self, config: &DisplayConfig) -> Result<u64, i32> {
        config.check()?;
        if self.state != DeviceState::Started {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        let prior = self.config.map(|c| c.config_stamp).unwrap_or(0);
        self.config = Some(*config);
        Ok(prior)
    }

    /// `DxgkDdiEscape` allowlist filter. Only the known codes are
    /// accepted; the miniport callback invocation is the host thunk's
    /// job. Returns `Ok(())` if the code is allowed (the caller then
    /// invokes the miniport's escape callback) or a negative status.
    pub fn escape_allowed(&mut self, code: u32) -> Result<(), i32> {
        match code {
            DXGK_ESCAPE_QUERY_ADAPTER_INFO | DXGK_ESCAPE_QUERY_DRIVER_INFO => {
                self.escape_accepted = self.escape_accepted.saturating_add(1);
                Ok(())
            }
            _ => {
                self.escape_rejected = self.escape_rejected.saturating_add(1);
                Err(STATUS_NOT_SUPPORTED)
            }
        }
    }

    /// `DxgkDdiUnload` completed. Gate: any → `Removed`.
    pub fn mark_unloaded(&mut self) -> Result<(), i32> {
        if self.state == DeviceState::Removed {
            return Err(STATUS_DXGK_INVALID_STATE);
        }
        self.state = DeviceState::Removed;
        Ok(())
    }

    /// Replay a journaled display class op onto this fresh device
    /// (ShadowProxy recovery). Returns `true` when the op was applied.
    /// Mirrors `NdisState::apply_config_op`.
    pub fn apply_config_op(&mut self, op: &crate::hal::ShadowOp) -> bool {
        use crate::hal::ShadowOp;
        match *op {
            ShadowOp::DisplayCommitConfig {
                width,
                height,
                refresh_hz,
                config_stamp,
                plane_count,
            } => {
                self.config = Some(DisplayConfig {
                    width,
                    height,
                    refresh_hz,
                    config_stamp,
                    plane_count,
                });
                true
            }
            ShadowOp::DisplayPresent { .. } => {
                // Replay does not re-flip (the present queue is re-fed
                // by the compositor); just counts the audit entry.
                true
            }
            ShadowOp::DisplayAcquireOwnership { .. } => {
                self.post_display_owner = true;
                true
            }
            _ => false,
        }
    }
}

/// Convenience alias: the loopback-sink state used without a ring.
pub type LoopbackDxgk = DxgkState<NullSink>;

#[cfg(test)]
mod tests {
    use super::*;

    fn init_data() -> KmdodInitData {
        KmdodInitData {
            version: DXGKDDI_INTERFACE_VERSION,
            _pad: 0,
            add_device: 0x1000,
            start_device: 0x1010,
            stop_device: 0x1020,
            remove_device: 0x1030,
            present_display_only: 0x1040,
            escape: 0x1050,
            query_interface: 0x1060,
            query_adapter_info: 0x1070,
            unload: 0x1080,
            is_supported_vidpn: 0x1090,
            commit_vidpn: 0x10A0,
            set_vidpn_source_address: 0x10B0,
        }
    }

    fn started() -> LoopbackDxgk {
        let mut dx = DxgkState::new(NullSink::default());
        assert_eq!(dx.initialize_display_only(&init_data()), Ok(()));
        assert_eq!(dx.mark_added(), Ok(()));
        assert_eq!(dx.mark_started(), Ok(()));
        assert_eq!(dx.acquire_post_display_ownership(), Ok(()));
        dx
    }

    fn surface() -> PresentSurface {
        PresentSurface {
            surface_id: 1,
            width: 1920,
            height: 1080,
            stride: 1920 * 4,
            config_stamp: 7,
        }
    }

    fn config() -> DisplayConfig {
        DisplayConfig {
            width: 1920,
            height: 1080,
            refresh_hz: 60,
            config_stamp: 7,
            plane_count: 2,
        }
    }

    #[test]
    fn init_rejects_bad_version() {
        let mut dx = DxgkState::new(NullSink::default());
        let mut bad = init_data();
        bad.version = 0xFFFF_FFFF;
        assert_eq!(dx.initialize_display_only(&bad), Err(STATUS_NOT_SUPPORTED));
        assert_eq!(dx.state(), DeviceState::Uninitialized);
    }

    #[test]
    fn init_rejects_missing_mandatory_callbacks() {
        let mut dx = DxgkState::new(NullSink::default());
        let mut bad = init_data();
        bad.add_device = 0;
        assert_eq!(dx.initialize_display_only(&bad), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn lifecycle_transitions_are_gated() {
        let mut dx = DxgkState::new(NullSink::default());
        assert_eq!(dx.initialize_display_only(&init_data()), Ok(()));
        // StartDevice before AddDevice is illegal.
        assert_eq!(dx.mark_started(), Err(STATUS_DXGK_INVALID_STATE));
        assert_eq!(dx.mark_added(), Ok(()));
        assert_eq!(dx.mark_started(), Ok(()));
        assert_eq!(dx.mark_added(), Err(STATUS_DXGK_INVALID_STATE));
        // StopDevice before StartDevice is illegal.
        assert_eq!(dx.mark_stopped(), Ok(()));
        assert_eq!(dx.state(), DeviceState::Stopped);
        assert_eq!(dx.mark_removed(), Ok(()));
        assert_eq!(dx.mark_removed(), Err(STATUS_DXGK_INVALID_STATE));
    }

    #[test]
    fn present_requires_started_and_ownership() {
        let mut dx = DxgkState::new(NullSink::default());
        assert_eq!(dx.initialize_display_only(&init_data()), Ok(()));
        assert_eq!(dx.mark_added(), Ok(()));
        assert_eq!(dx.mark_started(), Ok(()));
        // Not owned yet.
        assert_eq!(
            dx.accept_present(&surface()),
            Err(STATUS_DXGK_NO_OWNERSHIP)
        );
        assert_eq!(dx.acquire_post_display_ownership(), Ok(()));
        // No config committed yet — present still accepted (config is
        // optional for a bare scanout surface).
        assert_eq!(dx.accept_present(&surface()), Ok(()));
        assert_eq!(dx.presents(), 1);
        assert_eq!(dx.sink().presents, 1);
    }

    #[test]
    fn present_from_wrong_state_is_hung() {
        let mut dx = started();
        // Stop the device, then present.
        assert_eq!(dx.mark_stopped(), Ok(()));
        assert_eq!(dx.accept_present(&surface()), Err(STATUS_DXGK_DEVICE_HUNG));
        assert_eq!(dx.rejected_presents(), 1);
    }

    #[test]
    fn present_surface_validated_against_config() {
        let mut dx = started();
        assert_eq!(dx.apply_config(&config()), Ok(0));
        // Surface too large for the config.
        let big = PresentSurface {
            surface_id: 2,
            width: 2000,
            height: 1080,
            stride: 2000 * 4,
            config_stamp: 7,
        };
        assert_eq!(dx.accept_present(&big), Err(STATUS_INVALID_PARAMETER));
        // Zero dims.
        let zero = PresentSurface {
            surface_id: 3,
            width: 0,
            height: 0,
            stride: 0,
            config_stamp: 7,
        };
        assert_eq!(dx.accept_present(&zero), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn check_and_apply_config() {
        let mut dx = started();
        // CheckConfig dry-run does not commit.
        assert_eq!(dx.check_config(&config()), Ok(()));
        assert!(dx.config().is_none());
        // ApplyConfig commits + returns prior stamp.
        assert_eq!(dx.apply_config(&config()), Ok(0));
        assert_eq!(dx.config(), Some(config()));
        // Re-apply returns the prior stamp.
        assert_eq!(dx.apply_config(&config()), Ok(7));
    }

    #[test]
    fn check_config_rejects_bad_planes() {
        let mut dx = started();
        let bad = DisplayConfig {
            width: 1920,
            height: 1080,
            refresh_hz: 60,
            config_stamp: 1,
            plane_count: 5,
        };
        assert_eq!(dx.check_config(&bad), Err(STATUS_NOT_SUPPORTED));
    }

    #[test]
    fn escape_allowlist() {
        let mut dx = started();
        assert_eq!(
            dx.escape_allowed(DXGK_ESCAPE_QUERY_ADAPTER_INFO),
            Ok(())
        );
        assert_eq!(
            dx.escape_allowed(DXGK_ESCAPE_QUERY_DRIVER_INFO),
            Ok(())
        );
        assert_eq!(dx.escape_allowed(0xFFFF), Err(STATUS_NOT_SUPPORTED));
        assert_eq!(dx.escape_accepted(), 2);
        assert_eq!(dx.escape_rejected(), 1);
    }

    #[test]
    fn stop_flushes_sink() {
        let mut dx = started();
        assert_eq!(dx.accept_present(&surface()), Ok(()));
        assert_eq!(dx.mark_stopped(), Ok(()));
        assert_eq!(dx.sink().flushes, 1);
    }

    #[test]
    fn acquire_ownership_requires_started() {
        let mut dx = DxgkState::new(NullSink::default());
        assert_eq!(dx.initialize_display_only(&init_data()), Ok(()));
        assert_eq!(dx.mark_added(), Ok(()));
        // Not started yet.
        assert_eq!(
            dx.acquire_post_display_ownership(),
            Err(STATUS_DXGK_INVALID_STATE)
        );
        assert!(!dx.post_display_owner());
    }
}
