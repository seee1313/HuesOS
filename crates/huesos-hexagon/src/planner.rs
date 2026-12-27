//! MPO / Direct Scanout planner + per-frame composite plan.
//!
//! Pure policy, `#![forbid(unsafe_code)]`, host-testable. Decides which
//! top `≤4` layers can be promoted to hardware overlays (future `DCN
//! Vega 7`) and which dirty `TileBitset` bits Hexagon must blend with
//! the `256×4` wide-tile kernel. v1 stub always returns `overlays=[]`
//! on QEMU; on real HW it tags `fb_damage_clips`.

use crate::tile::{damage, TileBitset};

/// One submitted layer (client Surface VMO, already baked to Strips by HCF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layer {
    /// TileBitset index bits this layer covers (screen tile space, 32×32).
    /// On HuesOS built from `hexagon.hcr` z-order; on host filled via
    /// `TileBitset::from_rect`.
    pub bitset_id: usize,
    /// Z-order front→back (0 = frontmost).
    pub z: u16,
    /// Opaque? If true the planner may use it to occlude layers behind.
    pub opaque: bool,
    /// Eligible for MPO overlay? (fullscreen opaque, no alpha, no transform)
    pub overlay_eligible: bool,
    /// Surface handle generation (for `frame_drop` tracking).
    pub generation: u32,
}

/// One hardware overlay plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overlay {
    pub layer_idx: usize,
    pub z: u16,
}

/// Decision for a layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpoDecision {
    Overlay(Overlay),
    Composite,
    Occluded,
}

/// Full per-frame plan: what to overlay, what to composite, damage.
#[derive(Debug)]
pub struct CompositePlan<const N: usize> {
    /// Damage since previous frame (prev XOR next) in tile bits.
    pub damage: TileBitset<N>,
    /// Per-layer decisions (aligned with input `layers` order front→back).
    pub decisions: [MpoDecision; 16],
    pub decision_len: usize,
    /// Number of tiles that actually need blending (damage ∩ visible).
    pub dirty_tiles: usize,
    /// Frame should be dropped? (arena OOM, too many strips, etc.)
    pub frame_drop: bool,
}

impl<const N: usize> CompositePlan<N> {
    pub fn new() -> Self {
        Self {
            damage: TileBitset::new(),
            decisions: [MpoDecision::Composite; 16],
            decision_len: 0,
            dirty_tiles: 0,
            frame_drop: false,
        }
    }
}

impl<const N: usize> Default for CompositePlan<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Plan one frame.
///
/// * `layers` — front→back, ≤16.
/// * `prev_visible` / `next_visible` — aggregated visible TileBitsets of
///   previous and next frame (for damage).
/// * `max_overlays` — HW limit (4 on Vega 7, 0 on QEMU).
pub fn plan<const N: usize>(
    layers: &[Layer],
    _bitsets: &[TileBitset<N>],
    prev_visible: &TileBitset<N>,
    next_visible: &TileBitset<N>,
    max_overlays: usize,
) -> CompositePlan<N> {
    let mut out = CompositePlan::<N>::new();
    out.damage = damage(prev_visible, next_visible);
    out.decision_len = layers.len().min(16);
    out.dirty_tiles = out.damage.count();

    // Greedy overlay promotion: frontmost `≤max_overlays` eligible layers
    // that are opaque and not occluded become overlays; rest composite.
    // Occlusion is already baked into `next_visible`, so we just need
    // per-layer eligibility here — full occlusion walk is in `tile::occlusion_walk`
    // and feeds `next_visible` from the caller.
    let mut overlays_used = 0usize;
    let mut i = 0;
    while i < out.decision_len {
        let l = layers[i];
        if l.overlay_eligible && l.opaque && overlays_used < max_overlays {
            out.decisions[i] = MpoDecision::Overlay(Overlay {
                layer_idx: i,
                z: l.z,
            });
            overlays_used += 1;
        } else {
            out.decisions[i] = MpoDecision::Composite;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tile::TileBitset;

    #[test]
    fn plan_damage_and_mpo() {
        let prev = TileBitset::<1>::new();
        let mut next = TileBitset::<1>::new();
        next.set(0);
        next.set(1);
        let layers = [
            Layer {
                bitset_id: 0,
                z: 0,
                opaque: true,
                overlay_eligible: true,
                generation: 1,
            },
            Layer {
                bitset_id: 1,
                z: 1,
                opaque: false,
                overlay_eligible: false,
                generation: 1,
            },
        ];
        let bitsets = [next, next];
        let plan = plan::<1>(&layers, &bitsets, &prev, &next, 4);
        assert_eq!(plan.damage.count(), 2);
        assert_eq!(plan.dirty_tiles, 2);
        assert!(matches!(plan.decisions[0], MpoDecision::Overlay(_)));
        assert!(matches!(plan.decisions[1], MpoDecision::Composite));
    }

    #[test]
    fn plan_no_overlays_qemu() {
        let empty = TileBitset::<1>::new();
        let layers = [Layer {
            bitset_id: 0,
            z: 0,
            opaque: true,
            overlay_eligible: true,
            generation: 1,
        }];
        let bitsets = [empty];
        let plan = plan::<1>(&layers, &bitsets, &empty, &empty, 0);
        assert!(matches!(plan.decisions[0], MpoDecision::Composite));
        assert_eq!(plan.damage.count(), 0);
    }
}
