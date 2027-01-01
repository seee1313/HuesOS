//! `huesos-gfx-proto` — the native HGFX wire protocol for the HDDM /
//! HueKrnl graphics kernel (ADR-005).
//!
//! This crate holds the parts of the graphics stack that are pure
//! functions of bytes: the wire codec, the ADR validation decision cores
//! (ADR-001 cache, ADR-002 PDB, ADR-004 scheduling, ADR-006 budget),
//! the fence/VSync timeline, and the TDR recovery state machine. It exists
//! so those rules can be unit tested on the host without hardware or
//! QEMU — exactly the discipline `huesos-hxfs-proto` and
//! `huesos-hexagon` follow.
//!
//! The wire structs themselves live in [`huesos_abi::gfx`]; this crate
//! encodes, decodes, and validates them. `#![no_std]` by design: the
//! kernel, `huekrnl.exe`, and host tests share one safe codec.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod codec;
pub mod fence;
pub mod sched;
pub mod tdr;
pub mod validate;

use huesos_abi::gfx::{NegotiateMsg, VERSION};

/// Negotiate a handshake: the service and client agree on the min of
/// their versions, capped at the current wire version.
///
/// Returns the negotiated message plus whether the connection may proceed
/// (major-version mismatch is a hard `VersionMismatch`).
pub fn negotiate(
    client: &NegotiateMsg,
    service_features: u32,
) -> Result<NegotiateMsg, huesos_abi::gfx::GfxStatus> {
    if client.version != VERSION {
        return Err(huesos_abi::gfx::GfxStatus::VersionMismatch);
    }
    let negotiated_version = VERSION;
    // The negotiated feature set is the intersection of what the client
    // requested and what the service can honor (callers consult
    // [`negotiated_features`] for the active set).
    let _negotiated_features = client.client_features & service_features;
    Ok(NegotiateMsg {
        version: client.version,
        client_features: client.client_features,
        service_features,
        negotiated_version,
    })
}

/// The intersection of the client's requested features and the service's
/// supported features. Used after [`negotiate`] to decide which optional
/// capabilities (deadline, fence import/export, sparse VmBind, display
/// config) are active for this connection.
pub fn negotiated_features(client_features: u32, service_features: u32) -> u32 {
    client_features & service_features
}

/// Returns whether a specific feature was negotiated for a connection.
pub fn has_feature(negotiated: u32, feature: u32) -> bool {
    negotiated & feature != 0
}

/// The set of feature flags `huekrnl.exe` advertises it can honor (§13
/// phase 1–2 scope).
pub const SERVICE_FEATURES: u32 = huesos_abi::gfx::GFX_FEAT_DEADLINE
    | huesos_abi::gfx::GFX_FEAT_IMPORT_EXPORT_FENCE
    | huesos_abi::gfx::GFX_FEAT_DISPLAY_CONFIG;

/// Re-export the wire opcode enum for callers that only need the op.
pub use huesos_abi::gfx::GfxOp as GfxOpcode;

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_abi::gfx::{
        GfxHandle, GfxHandleKind, GfxOp, GfxStatus, MapGpuMsg, NegotiateMsg, GFX_FEAT_DEADLINE,
        GFX_FEAT_DISPLAY_CONFIG, GFX_FEAT_IMPORT_EXPORT_FENCE, GFX_MAP_RIGHT_READ,
        GFX_MAP_RIGHT_WRITE,
    };

    #[test]
    fn negotiate_accepts_matching_version() {
        let client = NegotiateMsg {
            version: VERSION,
            client_features: GFX_FEAT_DEADLINE,
            service_features: 0,
            negotiated_version: 0,
        };
        let negotiated = negotiate(&client, SERVICE_FEATURES).expect("negotiate ok");
        assert_eq!(negotiated.negotiated_version, VERSION);
        assert!(has_feature(
            negotiated_features(client.client_features, SERVICE_FEATURES),
            GFX_FEAT_DEADLINE
        ));
        assert!(!has_feature(
            negotiated_features(client.client_features, SERVICE_FEATURES),
            GFX_FEAT_DISPLAY_CONFIG
        ));
    }

    #[test]
    fn negotiate_rejects_version_mismatch() {
        let client = NegotiateMsg {
            version: VERSION + 1,
            client_features: 0,
            service_features: 0,
            negotiated_version: 0,
        };
        assert_eq!(
            negotiate(&client, SERVICE_FEATURES),
            Err(GfxStatus::VersionMismatch)
        );
    }

    #[test]
    fn negotiated_features_are_intersection() {
        let client = GFX_FEAT_DEADLINE | GFX_FEAT_DISPLAY_CONFIG;
        let service = GFX_FEAT_IMPORT_EXPORT_FENCE | GFX_FEAT_DISPLAY_CONFIG;
        let negotiated = negotiated_features(client, service);
        assert_eq!(negotiated, GFX_FEAT_DISPLAY_CONFIG);
        assert!(has_feature(negotiated, GFX_FEAT_DISPLAY_CONFIG));
        assert!(!has_feature(negotiated, GFX_FEAT_DEADLINE));
    }

    #[test]
    fn service_features_cover_phase_1_2() {
        // Phases 1–2 advertise deadline, fence import/export, and
        // display config. Sparse VmBind is a phase-2 v2 addition.
        assert!(has_feature(SERVICE_FEATURES, GFX_FEAT_DEADLINE));
        assert!(has_feature(SERVICE_FEATURES, GFX_FEAT_IMPORT_EXPORT_FENCE));
        assert!(has_feature(SERVICE_FEATURES, GFX_FEAT_DISPLAY_CONFIG));
        assert!(!has_feature(
            SERVICE_FEATURES,
            huesos_abi::gfx::GFX_FEAT_SPARSE_VM_BIND
        ));
    }

    #[test]
    fn opcode_decode_rejects_unknown() {
        assert!(GfxOp::from_raw(0).is_none());
        assert_eq!(GfxOp::from_raw(11), Some(GfxOp::Submit));
        assert_eq!(GfxOp::from_raw(0xFF), None);
    }

    #[test]
    fn handle_none_roundtrips() {
        let h = GfxHandle::none();
        assert_eq!(h.kind, GfxHandleKind::None);
    }

    #[test]
    fn map_gpu_rights_subset_check() {
        use crate::validate::{record_alloc, validate_map_gpu, ClientGpuState};
        let mut client = ClientGpuState::new(1 << 30);
        record_alloc(
            &mut client,
            1,
            64 * 1024,
            huesos_abi::gfx::CachePolicy::WriteBack,
        );
        let msg = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ | GFX_MAP_RIGHT_WRITE,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &msg), Ok(()));
    }
}
