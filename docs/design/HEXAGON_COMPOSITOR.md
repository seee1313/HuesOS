# Hexagon Compositor — Sparse Strips, TileBitset & HIVE-Driven Composition

Status: **draft (agreed with contributor, 2026-12-26)**
Scope: `crates/huesos-hexagon` (planned pure math, `#![no_std]` `#![forbid(unsafe_code)]`),
`hive/` / `crates/huesos-hive` (planned `hives/hexagon.hrl` → `hexagon.hcr` shared VMO),
future `huesos-arch` MPO / Timeline backends
Related: `docs/HIVE_FORMAT.md`, `docs/FRAMEBUFFER_POLICY.md`, `docs/TERMINAL_RENDERING.md`

## Why

HuesOS has no GPU and will not claim one in v1. The contributor was right
to separate **math from GUI**: a compositor is not a window decorator,
it is a deterministic function `layers × damage → spans` that must be
provable on the host without booting HuesOS.

The 2025–2026 breakthrough in `vello_cpu` / `vello_hybrid` (Sparse Strips)
gives us exactly that: a bounded-memory, allocation-free raster pipeline
that beats Cairo/Skia in the software/hybrid case while staying
host-testable. Hexagon adopts it, but splits the work correctly for a
microkernel.

## Three layers

```
Hexagon (server)  →  Hexagon Creation Framework (HCF, client lib)  →  DE / apps
      │                              │                               │
  composition only              rasterization                  widgets / toolkit
  damage, z-order, clip,        Bezier → Strips →             any DE can sit on
  MPO planning, VSync           Surface VMO                   top of HCF without
  no curves, no text shaping    curves, shadows, text         touching Hexagon
```

* **Hexagon** — a tiny Ring-3 server (future `hexagon-service`). Owns the
  `256×4` Wide-Tile blender, the screen `TileBitset`, and VSync.
  Front-to-back occlusion and damage are pure `u64` bit ops.
* **HCF** — linked into every GUI client (`hsh-gui`, games,
  `win64-runtime`). Owns the 6-stage strip pipeline and writes into the
  client's own `Surface VMO`. Hexagon never sees Bezier math.
* **DE** — any desktop environment. Talks only to Hexagon (geometry)
  and HCF (drawing). Swappable.

This is `math_hybrid` from the sync: **clients bake Strips, Hexagon
only composites them**. Hexagon stays ~2 KLoC and `cargo test` covers it.

## Sparse Strips — the 6 linear stages (borrowed from vello_cpu)

Every HCF frame writes into a **single bump slice** of a preallocated
per-frame `VMO` arena — no `malloc`/`free`, bounded memory, 100%
cache-local. Stages are linear, each consumes the previous slice:

1. **Stroke Expansion & Curve Flattening** — Bézier → polyline via
   Wang's formula / adaptive subdivision, directly into stack/VMO.
2. **Tile Generation (4×4 microtiles)** — per edge analytical coverage
   + winding, `32×32` tile grid.
3. **Strip Generation (8-byte packed)** — horizontal neighbour tiles
   coalesce into one dense descriptor

   ```rust
   #[repr(C, packed)] struct Strip { x: u16, y: u16, alpha_idx_fill_gap: u32 }
   // fill_gap = RLE length of transparent span inside the strip
   // alpha_idx = index into per-frame alpha LUT / gradient table
   ```

   Empty/fully-opaque spans collapse to `fill_gap` — eliminates
   `tile_alloc` and bounds per-frame memory.
4. **Coarse Rasterization (256×4 Wide Tiles)** — fill/gradient commands
   binned to wide tiles `256×4×4 bytes = 4 KiB` → fits L1. The natural
   shard point for `Ryzen 5 7430U` cores without locking.
5. **Fine Rasterization & Packing** — per wide tile, scalar + `AVX2`
   (`SSE4.2` fallback) blend, discharged straight to `Surface VMO`.
6. **Commit** — client sends `(Surface VMO handle, timeline_point)` to
   Hexagon; no CPU wait.

Host build uses scalar path; AVX2 path is `#[cfg(target_feature="avx2")]`
and bit-identical (golden PNG test).

## Hexagon top-level math (allocation-free)

While HCF renders *inside* each Surface VMO, Hexagon works *above* them
with fixed-size stack state only (`cargo test -p huesos-hexagon` without
QEMU):

* **TileBitset — damage & occlusion**

  ```rust
  // 32×32 tiles → FullHD ≈ 60×34 bits → [u64; 32] = 256 bytes
  // 64×64 tiles → 4K     ≈ 60×34 bits → [u64; 16] = 1 KiB
  struct TileBitset<const N: usize>([u64; N]);
  // ops: set, clear, union, intersect, iter_dirty(), count()
  ```

  Front-to-back walk over z-ordered layers: `occluded |= layer.bitset;
  visible = layer.bitset & !occluded`. Damage is `prev ^ next`.

* **256×4 cache-local blender** — the same wide-tile kernel HCF uses,
  reused to composite only the `Dirty` bits from `TileBitset`. No
  intermediate mask is ever allocated.

* **MPO / Direct Scanout queue** — up to 4 top layers are promoted to
  hardware planes (future `DCN Vega 7` overlay, `Multiplane Overlay`).
  Planner is pure: `fn plan(layers: &[Layer], bitset: &TileBitset) ->
  (Vec<Overlay>, Vec<CompositeSpan>)`. Stub in v1 returns
  `overlays=[]` on QEMU; on real HW it tags `fb_damage_clips`.

## Per-Frame Ring/Bump VMO

```
frame VMO (preallocated, e.g. 8 MiB for 4K)
[  offset: AtomicUsize  ]  ← bump pointer
[  stage 1 slice | stage 2 slice | ... | wide tiles ]
 ^ offset 0 on VSync ────────────────────────────────^
```

* Single atomic `fetch_add(size)` per allocation, reset `store(0)` on
  `present` (VSync) in one instruction.
* On HuesOS: `VMO` Capability with `READ|WRITE|TRANSFER`.
  On host: `&mut [u8]` + `Cell<usize>` — same API.
* Overflow → frame is dropped and counted (`hexagon:frame_drop`), never
  panics. Bound is `strips ≤ tiles × max_strips_per_tile`.

## HIVE-driven state — `hexagon.hcr` in Shared-VMO

Window geometry, z-order, input focus and `Channel`/`Port` policy are not
sent per frame over IPC. They live in a compiled hive:

```
hives/hexagon.hrl  →  hives/hexagon.hcr  →  /etc/hives/hexagon.hcr  (BOOTFS)
                                         ↘ shared VMO (READ-only to clients)
```

```hrl
hive hexagon {
  hive wm {
    key "/z-order" = "3,1,2";
    key "/focus"   = "hsh-gui";
  }
  hive caps {
    key "/hsh-gui/surface" = @caps(VMO:surface-hsh:rw);
  }
}
```

Clients and Hexagon read it via the zero-heap `HiveImage` (15 ns,
no syscalls) — same pattern as `services.hcr`/`drivers.hcr`.
Mutations go through `hived` (`SET /hexagon/wm/focus str=...`) and bump
`generation` so stale readers fail closed. See `docs/HIVE_FORMAT.md`.

## Explicit Sync — Timeline Semaphores (v1 stub, v2 HW)

Clients submit `Surface` as `(VMO handle, timeline_point: u64)` instead of
blocking on the CPU. Hexagon enqueues a hardware wait in the scanout/GPU
queue; no implicit buffer lock, no micro-freeze.

* v1 (host + QEMU): `timeline_point` is just a monotonic counter checked
  on the CPU (`if point <= completed { ready }`). Pure logic, no syscall.
* v2 (HuesOS): new `Timeline` kernel object (`Syscall::TimelineWait`
  / `Signal`) — same shape as `Futex`/`Port`, signalled by HCF worker
  or future GPU fence. Hexagon never busy-waits.

## What Hexagon v1 does NOT do

* No GPU, no shaders, no vsync IRQ handling beyond bumping the VMO
  offset to 0. Real `DCN` / `IOMMU` overlay programming is an
  `huesos-arch` backend behind the same `planner` trait.
* No curve/text raster inside Hexagon — that is HCF's job. Hexagon only
  sees `Strip` spans or `Surface VMO` handles.
* No window decorations or toolkit widgets — DE territory.

## Verification

* `cargo test -p huesos-hexagon` — TileBitset proptest, occlusion
  determinism, damage union, wide-tile scalar vs AVX2 bit-identical,
  MPO planner golden vectors. No QEMU required (the contributor's
  requirement).
* `scripts/ci-qemu-hexagon-smoke.sh` (future) — boot `hexagon.hcr`
  in Shared-VMO, 2 clients render via HCF into Surface VMOs, Hexagon
  composites one frame and checks `present_region` checksum.
* Fuzz: `cargo fuzz` over `Strip` decoder (malformed `fill_gap`
  must never panic or OOB).

## Open follow-ups

* Final `Strip` packed bits for `alpha_idx` vs `fill_gap` width
  (contributor to confirm `u32` split: e.g. `10 bits alpha | 22 bits gap`).
* Final per-frame arena size for 8K (likely `16 MiB`).
* Real `Timeline` kernel object design (reuse `Job` + `Futex` or new
  object). See `docs/IOMMU_VTD.md` pattern for Ring-0 / policy split.
* `huesos-fb` `present_region` → `MPO` passthrough wiring once `DCN`
  backend exists.

This document is the single source of truth for contributor vs Hexagon
split; update it in the same PR as any `huesos-hexagon` behaviour change.
