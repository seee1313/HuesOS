//! Hexagon compositor — pure math crate.
//!
//! `#![no_std]` `#![forbid(unsafe_code)]` by design (see
//! `docs/design/HEXAGON_COMPOSITOR.md`). No heap in the hot path,
//! no GPU, no syscalls. The 6-stage vello-style strip pipeline lives
//! in HCF (clients); Hexagon only composites the resulting
//! `Surface VMO` handles via `TileBitset` + `256×4` wide-tile blender
//! and `HIVE hexagon.hcr` state.
//!
//! Host-testable: `cargo test -p huesos-hexagon` must pass without
//! QEMU. AVX2 path is bit-identical to scalar (scalar is the truth).

#![no_std]
#![forbid(unsafe_code)]

pub mod blend;
pub mod bump;
pub mod planner;
pub mod strip;
pub mod tile;

/// Re-export for `huesos-abi` / `huesos-fb` consumers.
pub use bump::BumpArena;
pub use planner::{CompositePlan, Layer, MpoDecision, Overlay};
pub use strip::{Strip, StripSequence, MAX_FILL_GAP, MAX_ALPHA_IDX};
pub use tile::{TileBitset, TileCoord, TILE_32, TILE_64};

#[cfg(test)]
extern crate std;
