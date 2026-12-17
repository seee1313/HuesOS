//! Simple TUI Snake for the HuesOS terminal.
//!
//! Classic: `snake` — normal pace, no hazards.
//! Hard:    `snake hard` — every 2 apples a random event:
//!   1) Bombs (small / large blast radius)
//!   2) AK short burst across a row/col
//!   3) Homing rocket that chases the head for ~3s
//!
//! Controls: WASD/HJKL, Enter restart, Esc quit to shell.
//!
//! ## Rendering model
//!
//! Game *logic* advances in discrete grid steps (classic Snake rules:
//! collisions, growth, hazards are all defined on the integer grid).
//! *Rendering*, however, runs on its own, much higher-frequency clock and
//! interpolates every moving sprite (snake segments, bullets, the homing
//! rocket) between its previous grid cell and its current one. This is the
//! single change that makes the game feel smooth at every speed tier instead
//! of visibly "teleporting" once per logical step — the classic symptom of
//! coupling simulation rate to frame rate in a step-based game.

use libcanvas::framebuffer::{Canvas, TextFont};
use libcanvas::{Channel, ErrorCode, HandleValue};

const GRID_W: usize = 32;
const GRID_H: usize = 18;
const MAX_LEN: usize = GRID_W * GRID_H;
const HUD_HEIGHT: u32 = 58;
const EDGE_PAD: u32 = 8;

#[derive(Clone, Copy)]
struct Layout {
    cell: u32,
    board_x: u32,
    board_y: u32,
    board_w: u32,
    board_h: u32,
}

impl Layout {
    fn fullscreen(canvas: &Canvas) -> Self {
        let available_w = canvas.width().saturating_sub(EDGE_PAD * 2);
        let available_h = canvas.height().saturating_sub(HUD_HEIGHT + EDGE_PAD);
        let cell = (available_w / GRID_W as u32)
            .min(available_h / GRID_H as u32)
            .max(1);
        let board_w = cell * GRID_W as u32;
        let board_h = cell * GRID_H as u32;
        Self {
            cell,
            board_x: canvas.width().saturating_sub(board_w) / 2,
            board_y: HUD_HEIGHT,
            board_w,
            board_h,
        }
    }
}

// Snake pace is expressed only in kernel monotonic 100 Hz ticks. Never use
// RDTSC here: TSC frequency, virtualization and power management differ across
// devices and made identical builds run at different speeds.
const BASE_STEP_TICKS: u64 = 10;
const MIN_STEP_TICKS: u64 = 6;

// The render loop is decoupled from the simulation loop and polls/redraws at
// this cadence regardless of how fast the snake itself is currently moving.
// One tick (~10 ms @ 100 Hz) gives up to ~10 interpolated frames per logical
// step at the slowest speed and ~6 at the fastest — comfortably smooth on
// any display without burning CPU on a busy-loop.
const RENDER_FRAME_TICKS: u64 = 1;

// Fixed-point interpolation scale. 256 gives cheap shifts/mul instead of
// floating point, which we avoid entirely in this no_std context.
const INTERP_ONE: u16 = 256;

// Hard-mode event limits and lifetimes, all expressed in snake steps.
const MAX_BOMBS: usize = 6;
const MAX_BULLETS: usize = 16;
const ROCKET_LIFE_STEPS: u32 = 30;
const BOMB_FUSE_SMALL: u32 = 12;
const BOMB_FUSE_LARGE: u32 = 16;
const BOMB_R_SMALL: i16 = 1;
const BOMB_R_LARGE: i16 = 2;
const AK_BURST: usize = 5;
const KEY_ARROW_UP: u8 = 0x80;
const KEY_ARROW_DOWN: u8 = 0x81;
const KEY_ARROW_LEFT: u8 = 0x82;
const KEY_ARROW_RIGHT: u8 = 0x83;

fn step_delay_ticks(score: u32) -> u64 {
    // Mild speed-up: every 5 food, -1 tick/10 ms, never below MIN_STEP_TICKS.
    let faster_ticks = score as u64 / 5;
    BASE_STEP_TICKS
        .saturating_sub(faster_ticks)
        .max(MIN_STEP_TICKS)
}

/// Drain every buffered keyboard event without blocking. Used at the top of
/// each render frame so input latency is never worse than one render tick,
/// independent of how slow/fast the snake itself is currently stepping.
fn poll_input(keyboard: &Channel, dir: Dir, pending: &mut Dir, phase: Phase) -> Option<Action> {
    let mut buf = [0u8; 16];

    loop {
        match keyboard.read_into(&mut buf) {
            Ok(n) if n > 0 => {
                if let Some(action) = apply_input(&buf[..n], dir, pending, phase) {
                    return Some(action);
                }
            }
            _ => break,
        }
    }

    None
}

/// Block for at most one render tick waiting on the keyboard channel. This
/// is what paces the render loop: on hardware without a working monotonic
/// clock we still make forward progress via `fallback_ticks`.
fn wait_render_tick(
    keyboard: &Channel,
    dir: Dir,
    pending: &mut Dir,
    phase: Phase,
    fallback_ticks: &mut u64,
) -> Option<Action> {
    let mut buf = [0u8; 16];

    let action = match keyboard.read_into_timeout(&mut buf, RENDER_FRAME_TICKS) {
        Ok(n) if n > 0 => apply_input(&buf[..n], dir, pending, phase),
        Err(ErrorCode::TimedOut) => None,
        _ => None,
    };

    if libcanvas::system::monotonic_ticks().is_err() {
        *fallback_ticks = fallback_ticks.saturating_add(RENDER_FRAME_TICKS);
    }

    action
}

fn apply_input(msg: &[u8], dir: Dir, pending: &mut Dir, phase: Phase) -> Option<Action> {
    let action = decode(msg)?;
    match phase {
        Phase::Playing => match action {
            Action::Dir(next) => {
                if !is_opposite(dir, next) && !is_opposite(*pending, next) {
                    *pending = next;
                }
                None
            }
            Action::Esc => Some(Action::Esc),
            Action::Enter => None,
        },
        Phase::GameOver => match action {
            Action::Enter | Action::Esc => Some(action),
            Action::Dir(_) => None,
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Up,
    Down,
    Left,
    Right,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Playing,
    GameOver,
}

#[derive(Clone, Copy)]
struct Point {
    x: u8,
    y: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BombKind {
    Small,
    Large,
}

#[derive(Clone, Copy)]
struct Bomb {
    pos: Point,
    fuse: u32,
    kind: BombKind,
    alive: bool,
}

#[derive(Clone, Copy)]
struct Bullet {
    pos: Point,
    dir: Dir,
    alive: bool,
    /// Accumulated slowdown: the bullet skips this many upcoming steps.
    /// Grows by 1 every time the bullet punches through a regular apple.
    /// Also reused as an initial-delay counter when a burst is fired, so
    /// muzzle rounds leave the barrel one step apart instead of stacking
    /// on the same cell (see `fire_ak`).
    slow: u8,
}

#[derive(Clone, Copy)]
struct Rocket {
    pos: Point,
    life: u32,
    alive: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventBanner {
    None,
    Bombs,
    Ak,
    Rocket,
}

#[derive(Clone, Copy)]
struct GoldFood {
    pos: Point,
    ttl: u32,
}

/// A shallow copy of every moving entity's position, taken immediately
/// before a logical step is applied. The renderer interpolates from this
/// snapshot to the post-step state, which is what actually produces smooth
/// on-screen motion regardless of the current step interval.
#[derive(Clone, Copy)]
struct MotionSnapshot {
    body: [Point; MAX_LEN],
    len: usize,
    bullets: [Bullet; MAX_BULLETS],
    rocket: Rocket,
}

fn capture_motion(
    body: &[Point; MAX_LEN],
    len: usize,
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
) -> MotionSnapshot {
    MotionSnapshot {
        body: *body,
        len,
        bullets: *bullets,
        rocket: *rocket,
    }
}

/// Fraction of the current step interval that has elapsed, in
/// [0, INTERP_ONE] fixed-point. Degenerates to "fully advanced" if the
/// interval is empty or already behind us, so callers never need a
/// separate zero-length-interval branch.
fn interpolation_alpha(now: u64, start: u64, end: u64) -> u16 {
    if end <= start {
        return INTERP_ONE;
    }
    let span = end - start;
    let elapsed = now.saturating_sub(start).min(span);
    ((elapsed.saturating_mul(INTERP_ONE as u64)) / span) as u16
}

/// Run Snake. `hard` enables random hazard events every 2 apples.
pub fn run(keyboard: &Channel, hard: bool, frame_draw: Option<HandleValue>) {
    let canvas = match frame_draw {
        Some(cap) => Canvas::new_fullscreen_with_cap(cap),
        None => Canvas::new_fullscreen(),
    };
    let Ok(canvas) = canvas else {
        return;
    };

    let layout = Layout::fullscreen(&canvas);
    let mut renderer = Renderer::new();

    let mut body = [Point { x: 0, y: 0 }; MAX_LEN];
    let mut len = 0usize;
    let mut dir = Dir::Right;
    let mut pending = Dir::Right;
    let mut food = Point { x: 10, y: 8 };
    let mut gold_food: Option<GoldFood> = None;
    let mut phase = Phase::Playing;
    let mut score = 0u32;
    let mut rng = 0xC0FF_EE42u32;

    let mut bombs = [Bomb {
        pos: Point { x: 0, y: 0 },
        fuse: 0,
        kind: BombKind::Small,
        alive: false,
    }; MAX_BOMBS];
    let mut bullets = [Bullet {
        pos: Point { x: 0, y: 0 },
        dir: Dir::Right,
        alive: false,
        slow: 0,
    }; MAX_BULLETS];
    let mut rocket = Rocket {
        pos: Point { x: 0, y: 0 },
        life: 0,
        alive: false,
    };
    let mut banner = EventBanner::None;
    let mut banner_ttl: u32 = 0;
    // Pending event to fire right after eating (when score hits 2,4,6…).
    let mut pending_event = false;

    reset(
        &mut body,
        &mut len,
        &mut dir,
        &mut pending,
        &mut food,
        &mut gold_food,
        &mut score,
        &mut phase,
        &mut rng,
        &mut bombs,
        &mut bullets,
        &mut rocket,
        &mut banner,
        &mut banner_ttl,
        &mut pending_event,
    );

    let mut fallback_ticks = 0u64;
    let start_tick = libcanvas::system::monotonic_ticks().unwrap_or(fallback_ticks);

    // `last_step_tick` / `next_step_tick` bound the interval the renderer
    // interpolates across. `motion` is the pre-step snapshot that interval
    // interpolates *from*.
    let mut last_step_tick = start_tick;
    let mut next_step_tick = start_tick.saturating_add(step_delay_ticks(score));
    let mut motion = capture_motion(&body, len, &bullets, &rocket);

    let mut queued_action: Option<Action> = None;
    let mut last_render_tick = u64::MAX;

    loop {
        if queued_action.is_none() {
            queued_action = poll_input(keyboard, dir, &mut pending, phase);
        }

        if let Some(action) = queued_action.take() {
            match phase {
                Phase::Playing => {
                    // Only Esc is returned from input handling in Playing.
                    if matches!(action, Action::Esc) {
                        return;
                    }
                }
                Phase::GameOver => match action {
                    Action::Enter => {
                        reset(
                            &mut body,
                            &mut len,
                            &mut dir,
                            &mut pending,
                            &mut food,
                            &mut gold_food,
                            &mut score,
                            &mut phase,
                            &mut rng,
                            &mut bombs,
                            &mut bullets,
                            &mut rocket,
                            &mut banner,
                            &mut banner_ttl,
                            &mut pending_event,
                        );

                        let now = libcanvas::system::monotonic_ticks().unwrap_or(fallback_ticks);
                        last_step_tick = now;
                        next_step_tick = now.saturating_add(step_delay_ticks(score));
                        motion = capture_motion(&body, len, &bullets, &rocket);
                        continue;
                    }
                    Action::Esc => return,
                    Action::Dir(_) => {}
                },
            }
        }

        let now = libcanvas::system::monotonic_ticks().unwrap_or(fallback_ticks);

        if phase == Phase::Playing {
            // A render frame may straddle zero, one, or (under load) several
            // logical steps. We cap the catch-up run so a stalled renderer
            // can never turn into an unbounded replay of buffered steps.
            let mut catch_up = 0u8;

            while now >= next_step_tick {
                motion = capture_motion(&body, len, &bullets, &rocket);

                dir = pending;

                if !step(
                    &mut body,
                    &mut len,
                    dir,
                    &mut food,
                    &mut gold_food,
                    &mut score,
                    &mut rng,
                    hard,
                    &mut pending_event,
                    &bombs,
                    &bullets,
                    &rocket,
                ) {
                    phase = Phase::GameOver;
                    break;
                }

                if hard && pending_event && phase == Phase::Playing {
                    pending_event = false;
                    spawn_event(
                        &mut rng,
                        &body,
                        len,
                        &mut bombs,
                        &mut bullets,
                        &mut rocket,
                        &mut banner,
                        &mut banner_ttl,
                    );
                }

                if hard
                    && phase == Phase::Playing
                    && !tick_hazards(
                        &mut bombs,
                        &mut bullets,
                        &mut rocket,
                        &body,
                        len,
                        &mut rng,
                        &mut food,
                        &mut gold_food,
                    )
                {
                    phase = Phase::GameOver;
                    break;
                }

                if banner_ttl > 0 {
                    banner_ttl -= 1;
                    if banner_ttl == 0 {
                        banner = EventBanner::None;
                    }
                }

                last_step_tick = next_step_tick;
                next_step_tick = last_step_tick.saturating_add(step_delay_ticks(score));

                catch_up = catch_up.saturating_add(1);
                if catch_up >= 4 && now >= next_step_tick {
                    // Snap instead of continuing to replay: a long stall
                    // (e.g. paused VM) should not produce a multi-second
                    // fast-forward animation once the renderer resumes.
                    motion = capture_motion(&body, len, &bullets, &rocket);
                    last_step_tick = now;
                    next_step_tick = now.saturating_add(step_delay_ticks(score));
                    break;
                }
            }
        }

        let render_now = libcanvas::system::monotonic_ticks().unwrap_or(fallback_ticks);
        let alpha = if phase == Phase::Playing {
            interpolation_alpha(render_now, last_step_tick, next_step_tick)
        } else {
            INTERP_ONE
        };

        let phase_dirty = !renderer.initialized || phase != renderer.previous_phase;
        let should_render =
            phase_dirty || (phase == Phase::Playing && render_now != last_render_tick);

        if should_render {
            draw_frame_smooth(
                &mut renderer,
                &canvas,
                &layout,
                hard,
                &motion,
                &body,
                len,
                food,
                gold_food,
                phase,
                score,
                &bombs,
                &bullets,
                &rocket,
                banner,
                alpha,
            );
            last_render_tick = render_now;
        }

        queued_action = wait_render_tick(keyboard, dir, &mut pending, phase, &mut fallback_ticks);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "no_std game state uses explicit fixed-capacity buffers; aggregation is tracked separately"
)]
fn reset(
    body: &mut [Point; MAX_LEN],
    len: &mut usize,
    dir: &mut Dir,
    pending: &mut Dir,
    food: &mut Point,
    gold_food: &mut Option<GoldFood>,
    score: &mut u32,
    phase: &mut Phase,
    rng: &mut u32,
    bombs: &mut [Bomb; MAX_BOMBS],
    bullets: &mut [Bullet; MAX_BULLETS],
    rocket: &mut Rocket,
    banner: &mut EventBanner,
    banner_ttl: &mut u32,
    pending_event: &mut bool,
) {
    body[0] = Point { x: 8, y: 8 };
    body[1] = Point { x: 7, y: 8 };
    body[2] = Point { x: 6, y: 8 };
    *len = 3;
    *dir = Dir::Right;
    *pending = Dir::Right;
    *score = 0;
    *phase = Phase::Playing;
    *gold_food = None;
    *food = spawn_food(body, *len, rng, bombs, bullets, rocket, *gold_food, None);
    for b in bombs.iter_mut() {
        b.alive = false;
    }
    for b in bullets.iter_mut() {
        b.alive = false;
    }
    rocket.alive = false;
    *banner = EventBanner::None;
    *banner_ttl = 0;
    *pending_event = false;
}

#[expect(
    clippy::too_many_arguments,
    reason = "no_std game state uses explicit fixed-capacity buffers; aggregation is tracked separately"
)]
fn step(
    body: &mut [Point; MAX_LEN],
    len: &mut usize,
    dir: Dir,
    food: &mut Point,
    gold_food: &mut Option<GoldFood>,
    score: &mut u32,
    rng: &mut u32,
    hard: bool,
    pending_event: &mut bool,
    bombs: &[Bomb; MAX_BOMBS],
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
) -> bool {
    let head = body[0];
    let mut nx = head.x as i16;
    let mut ny = head.y as i16;
    match dir {
        Dir::Up => ny -= 1,
        Dir::Down => ny += 1,
        Dir::Left => nx -= 1,
        Dir::Right => nx += 1,
    }
    if nx < 0 || ny < 0 || nx as usize >= GRID_W || ny as usize >= GRID_H {
        return false;
    }
    let next = Point {
        x: nx as u8,
        y: ny as u8,
    };

    let eat = next.x == food.x && next.y == food.y;

    let mut eat_gold = false;
    if let Some(gf) = gold_food {
        if next.x == gf.pos.x && next.y == gf.pos.y {
            eat_gold = true;
        }
    }

    // Self-collision, with one deliberate exception: when the snake is not
    // growing this step, the tail cell it currently occupies will be
    // vacated in the very same step, so moving into it is legal (this is
    // standard Snake behaviour — without it, following your own tail at
    // full speed is an illegitimate death).
    let collision_len = if eat { *len } else { (*len).saturating_sub(1) };
    for segment in body.iter().take(collision_len) {
        if segment.x == next.x && segment.y == next.y {
            return false;
        }
    }

    if eat {
        if *len + 1 < MAX_LEN {
            *len += 1;
        }
        *score = score.saturating_add(1);
        if hard && (*score).is_multiple_of(2) {
            *pending_event = true;
        }
    } else if eat_gold {
        *score = score.saturating_add(3);
        *gold_food = None;
        if hard {
            *pending_event = true;
        }
    }

    // Guard against a zero-length body: `*len - 1` would underflow.
    // Today `reset()` seeds len=3 and it only grows, but this keeps
    // `step()` safe if a future caller ever runs it with an empty body.
    if *len > 0 {
        let mut i = *len - 1;
        while i > 0 {
            body[i] = body[i - 1];
            i -= 1;
        }
        body[0] = next;
    } else {
        body[0] = next;
        *len = 1;
    }

    if eat {
        *food = spawn_food(body, *len, rng, bombs, bullets, rocket, *gold_food, None);

        // 20% chance to spawn a Golden Apple (Gold Food)
        *rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        if gold_food.is_none() && (*rng).is_multiple_of(5) {
            // Pass the freshly respawned regular apple as `avoid` so the gold
            // apple can never overlap it. Previously we relied on a
            // `(+3, +3) % GRID` fallback that could land on the snake, a
            // bomb, or a bullet.
            let gp = spawn_food(body, *len, rng, bombs, bullets, rocket, None, Some(*food));
            *gold_food = Some(GoldFood {
                pos: gp,
                ttl: 30, // 30 steps active
            });
        }
    }

    // Tick golden apple TTL
    if let Some(gf) = gold_food {
        let mut updated_gf = *gf;
        if updated_gf.ttl > 0 {
            updated_gf.ttl -= 1;
            if updated_gf.ttl == 0 {
                *gold_food = None;
            } else {
                *gold_food = Some(updated_gf);
            }
        }
    }

    true
}

#[expect(
    clippy::too_many_arguments,
    reason = "no_std game state uses explicit fixed-capacity buffers; aggregation is tracked separately"
)]
fn spawn_food(
    body: &[Point; MAX_LEN],
    len: usize,
    rng: &mut u32,
    bombs: &[Bomb; MAX_BOMBS],
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
    gold_food: Option<GoldFood>,
    // Extra cell to avoid — used when spawning a gold apple to keep it off
    // the freshly respawned regular apple.
    avoid: Option<Point>,
) -> Point {
    for _ in 0..512 {
        *rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        let x = (*rng as usize % GRID_W) as u8;
        let y = ((*rng >> 16) as usize % GRID_H) as u8;

        let mut free = true;
        for segment in body.iter().take(len) {
            if segment.x == x && segment.y == y {
                free = false;
                break;
            }
        }
        if free {
            for b in bombs.iter() {
                if b.alive && b.pos.x == x && b.pos.y == y {
                    free = false;
                    break;
                }
            }
        }
        if free {
            for b in bullets.iter() {
                if b.alive && b.pos.x == x && b.pos.y == y {
                    free = false;
                    break;
                }
            }
        }
        if free && rocket.alive && rocket.pos.x == x && rocket.pos.y == y {
            free = false;
        }
        if free {
            if let Some(gf) = gold_food {
                if gf.pos.x == x && gf.pos.y == y {
                    free = false;
                }
            }
        }
        if free {
            if let Some(a) = avoid {
                if a.x == x && a.y == y {
                    free = false;
                }
            }
        }

        if free {
            return Point { x, y };
        }
    }
    Point { x: 1, y: 1 }
}

fn is_opposite(a: Dir, b: Dir) -> bool {
    matches!(
        (a, b),
        (Dir::Up, Dir::Down)
            | (Dir::Down, Dir::Up)
            | (Dir::Left, Dir::Right)
            | (Dir::Right, Dir::Left)
    )
}

fn on_snake(body: &[Point; MAX_LEN], len: usize, point: Point) -> bool {
    body.iter()
        .take(len)
        .any(|segment| segment.x == point.x && segment.y == point.y)
}

#[expect(
    clippy::too_many_arguments,
    reason = "no_std game state uses explicit fixed-capacity buffers; aggregation is tracked separately"
)]
fn spawn_event(
    rng: &mut u32,
    body: &[Point; MAX_LEN],
    len: usize,
    bombs: &mut [Bomb; MAX_BOMBS],
    bullets: &mut [Bullet; MAX_BULLETS],
    rocket: &mut Rocket,
    banner: &mut EventBanner,
    banner_ttl: &mut u32,
) {
    *rng = rng.wrapping_mul(1103515245).wrapping_add(12345);
    let kind = *rng % 3;
    match kind {
        0 => {
            // Bombs: 1–2 small and maybe 1 large
            *banner = EventBanner::Bombs;
            *banner_ttl = 18;
            let n_small = 1 + (*rng >> 8) as usize % 2;
            for _ in 0..n_small {
                place_bomb(rng, body, len, bombs, BombKind::Small);
            }
            if (*rng >> 16) & 1 == 1 {
                place_bomb(rng, body, len, bombs, BombKind::Large);
            }
        }
        1 => {
            // AK burst from a board edge toward the head row/col
            *banner = EventBanner::Ak;
            *banner_ttl = 14;
            fire_ak(rng, body, bullets);
        }
        _ => {
            // Homing rocket near opposite side of head
            *banner = EventBanner::Rocket;
            *banner_ttl = 18;
            let head = body[0];
            rocket.pos = Point {
                x: if head.x < (GRID_W as u8 / 2) {
                    (GRID_W as u8).saturating_sub(2)
                } else {
                    1
                },
                y: if head.y < (GRID_H as u8 / 2) {
                    (GRID_H as u8).saturating_sub(2)
                } else {
                    1
                },
            };
            rocket.life = ROCKET_LIFE_STEPS;
            rocket.alive = true;
        }
    }
}

fn place_bomb(
    rng: &mut u32,
    body: &[Point; MAX_LEN],
    len: usize,
    bombs: &mut [Bomb; MAX_BOMBS],
    kind: BombKind,
) {
    let slot = bombs.iter_mut().find(|b| !b.alive);
    let Some(slot) = slot else {
        return;
    };
    for _ in 0..64 {
        *rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        let p = Point {
            x: (*rng as usize % GRID_W) as u8,
            y: ((*rng >> 16) as usize % GRID_H) as u8,
        };
        // Prefer not on head
        if body[0].x == p.x && body[0].y == p.y {
            continue;
        }
        let _ = len;
        slot.pos = p;
        slot.kind = kind;
        slot.fuse = match kind {
            BombKind::Small => BOMB_FUSE_SMALL,
            BombKind::Large => BOMB_FUSE_LARGE,
        };
        slot.alive = true;
        return;
    }
}

/// Fire a short burst of `AK_BURST` rounds from a board edge toward the
/// snake's current row/column.
///
/// All rounds share the same muzzle cell and travel direction; they are
/// staggered purely via `Bullet::slow`, which we already use as a
/// per-step "skip movement" counter for apple pierce-through cooldown.
/// Reusing it here as an initial firing delay means round *N* simply waits
/// *N* extra steps before its first move — a real staggered burst — without
/// needing to compute a backward-offset spawn cell (which previously
/// clipped at the board edge and stacked every round on one tile).
fn fire_ak(rng: &mut u32, body: &[Point; MAX_LEN], bullets: &mut [Bullet; MAX_BULLETS]) {
    let head = body[0];
    *rng = rng.wrapping_mul(22695477).wrapping_add(1);
    // Prefer horizontal or vertical sweep through the head.
    let horizontal = (*rng & 1) == 0;
    let (start, dir) = if horizontal {
        if head.x < GRID_W as u8 / 2 {
            (Point { x: 0, y: head.y }, Dir::Right)
        } else {
            (
                Point {
                    x: (GRID_W as u8).saturating_sub(1),
                    y: head.y,
                },
                Dir::Left,
            )
        }
    } else if head.y < GRID_H as u8 / 2 {
        (Point { x: head.x, y: 0 }, Dir::Down)
    } else {
        (
            Point {
                x: head.x,
                y: (GRID_H as u8).saturating_sub(1),
            },
            Dir::Up,
        )
    };

    let mut placed = 0usize;
    for b in bullets.iter_mut() {
        if placed >= AK_BURST {
            break;
        }
        if b.alive {
            continue;
        }
        b.pos = start;
        b.dir = dir;
        b.alive = true;
        b.slow = placed as u8;
        placed += 1;
    }
}

#[allow(dead_code, reason = "kept for future direction-introspection helpers")]
fn opposite(d: Dir) -> Dir {
    match d {
        Dir::Up => Dir::Down,
        Dir::Down => Dir::Up,
        Dir::Left => Dir::Right,
        Dir::Right => Dir::Left,
    }
}

fn step_point(p: Point, d: Dir) -> Option<Point> {
    let mut x = p.x as i16;
    let mut y = p.y as i16;
    match d {
        Dir::Up => y -= 1,
        Dir::Down => y += 1,
        Dir::Left => x -= 1,
        Dir::Right => x += 1,
    }
    if x < 0 || y < 0 || x as usize >= GRID_W || y as usize >= GRID_H {
        None
    } else {
        Some(Point {
            x: x as u8,
            y: y as u8,
        })
    }
}

/// Tick bombs/bullets/rocket. Returns false if snake dies.
#[expect(
    clippy::too_many_arguments,
    reason = "no_std game state uses explicit fixed-capacity buffers; aggregation is tracked separately"
)]
fn tick_hazards(
    bombs: &mut [Bomb; MAX_BOMBS],
    bullets: &mut [Bullet; MAX_BULLETS],
    rocket: &mut Rocket,
    body: &[Point; MAX_LEN],
    len: usize,
    rng: &mut u32,
    food: &mut Point,
    gold_food: &mut Option<GoldFood>,
) -> bool {
    // Bombs: countdown and explode
    for b in bombs.iter_mut() {
        if !b.alive {
            continue;
        }
        if b.fuse > 0 {
            b.fuse -= 1;
        }
        if b.fuse == 0 {
            let r = match b.kind {
                BombKind::Small => BOMB_R_SMALL,
                BombKind::Large => BOMB_R_LARGE,
            };
            if blast_hits_snake(b.pos, r, body, len) {
                b.alive = false;
                return false;
            }
            b.alive = false;
        }
    }

    // Bullets fly one cell per step, unless they are cooling down after
    // punching through an apple. Each pierced apple adds +1 tick of skip
    // to the cumulative `slow` counter, so a bullet that eats many apples
    // eventually grinds to a near-halt (but never dies from cooldown alone).
    //
    // Interaction rules (see PR notes):
    //   * Regular apple  -> bullet keeps flying, apple respawns,   slow += 1
    //   * Gold apple     -> bullet dies, gold apple survives (armor)
    //   * Snake body     -> bullet dies, snake dies (game over)
    //   * Board edge     -> bullet dies
    //
    // We iterate by index because respawning a pierced apple needs to call
    // spawn_food(..., bullets, ...) which conflicts with an iter_mut()
    // borrow on the bullets slice. A snapshot copy lets us pass the bullet
    // positions into spawn_food while still mutating `bullets` here.
    for i in 0..bullets.len() {
        if !bullets[i].alive {
            continue;
        }
        // Snake standing where the bullet already is? That still kills.
        if on_snake(body, len, bullets[i].pos) {
            bullets[i].alive = false;
            return false;
        }
        // Cooldown: skip this step's movement but keep the bullet alive.
        if bullets[i].slow > 0 {
            bullets[i].slow -= 1;
            continue;
        }
        match step_point(bullets[i].pos, bullets[i].dir) {
            Some(np) => {
                bullets[i].pos = np;
                if on_snake(body, len, bullets[i].pos) {
                    bullets[i].alive = false;
                    return false;
                }
                // Gold apple acts as armor: bullet dies, apple survives.
                if let Some(gf) = *gold_food {
                    if gf.pos.x == bullets[i].pos.x && gf.pos.y == bullets[i].pos.y {
                        bullets[i].alive = false;
                        continue;
                    }
                }
                // Regular apple: pierce through, respawn it, accumulate slow.
                if food.x == bullets[i].pos.x && food.y == bullets[i].pos.y {
                    let bullets_snapshot = *bullets;
                    *food = spawn_food(
                        body,
                        len,
                        rng,
                        bombs,
                        &bullets_snapshot,
                        rocket,
                        *gold_food,
                        None,
                    );
                    bullets[i].slow = bullets[i].slow.saturating_add(1);
                }
            }
            None => bullets[i].alive = false,
        }
    }

    // Homing rocket: chase head for ROCKET_LIFE_STEPS
    if rocket.alive {
        if on_snake(body, len, rocket.pos) {
            rocket.alive = false;
            return false;
        }
        if rocket.life == 0 {
            rocket.alive = false;
        } else {
            rocket.life -= 1;
            let head = body[0];
            // Step one cell toward head (Manhattan greedy, random on tie).
            let dx = head.x as i16 - rocket.pos.x as i16;
            let dy = head.y as i16 - rocket.pos.y as i16;
            *rng = rng.wrapping_mul(1103515245).wrapping_add(12345);
            let prefer_x = if dx.abs() == dy.abs() {
                (*rng & 1) == 0
            } else {
                dx.abs() > dy.abs()
            };
            let dir = if prefer_x {
                if dx > 0 {
                    Dir::Right
                } else if dx < 0 {
                    Dir::Left
                } else if dy > 0 {
                    Dir::Down
                } else {
                    Dir::Up
                }
            } else if dy > 0 {
                Dir::Down
            } else if dy < 0 {
                Dir::Up
            } else if dx > 0 {
                Dir::Right
            } else {
                Dir::Left
            };
            if let Some(np) = step_point(rocket.pos, dir) {
                rocket.pos = np;
            }
            if on_snake(body, len, rocket.pos) {
                rocket.alive = false;
                return false;
            }
            if rocket.life == 0 {
                rocket.alive = false;
            }
        }
    }

    true
}

fn blast_hits_snake(center: Point, radius: i16, body: &[Point; MAX_LEN], len: usize) -> bool {
    body.iter().take(len).any(|segment| {
        let dx = segment.x as i16 - center.x as i16;
        let dy = segment.y as i16 - center.y as i16;
        dx.abs() <= radius && dy.abs() <= radius
    })
}

enum Action {
    Dir(Dir),
    Enter,
    Esc,
}

fn decode(msg: &[u8]) -> Option<Action> {
    match msg {
        [b'k', 1, b] | [b'c', b] => match *b {
            b'w' | b'W' | b'k' | b'K' | KEY_ARROW_UP => Some(Action::Dir(Dir::Up)),
            b's' | b'S' | b'j' | b'J' | KEY_ARROW_DOWN => Some(Action::Dir(Dir::Down)),
            b'a' | b'A' | b'h' | b'H' | KEY_ARROW_LEFT => Some(Action::Dir(Dir::Left)),
            b'd' | b'D' | b'l' | b'L' | KEY_ARROW_RIGHT => Some(Action::Dir(Dir::Right)),
            27 => Some(Action::Esc),
            b'\n' => Some(Action::Enter),
            _ => None,
        },
        [b'k', 0, _] => None,
        b"enter" => Some(Action::Enter),
        b"backspace" => None,
        _ => None,
    }
}

/// Owns everything needed to decide *how much* of the frame actually needs
/// repainting.
///
/// Two optimizations matter here:
///   * `GameOver` is a static screen — once painted, we stop touching the
///     framebuffer entirely until Enter/Esc fires, saving all render cost
///     while the player reads the score.
///   * While `Playing`, the HUD (score/banner/gold TTL) only changes on
///     logical steps, not on every interpolated render frame, so it is
///     diffed and only re-uploaded when one of its inputs actually changed.
struct Renderer {
    initialized: bool,
    previous_phase: Phase,
    previous_hard: bool,
    previous_score: u32,
    previous_gold_ttl: u32,
    previous_banner: EventBanner,
    frames: u64,
    presents: u64,
}

impl Renderer {
    const fn new() -> Self {
        Self {
            initialized: false,
            previous_phase: Phase::Playing,
            previous_hard: false,
            previous_score: 0,
            previous_gold_ttl: 0,
            previous_banner: EventBanner::None,
            frames: 0,
            presents: 0,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fixed-capacity no_std game state is passed without allocation"
    )]
    fn draw_smooth(
        &mut self,
        canvas: &Canvas,
        layout: &Layout,
        hard: bool,
        motion: &MotionSnapshot,
        body: &[Point; MAX_LEN],
        len: usize,
        food: Point,
        gold_food: Option<GoldFood>,
        phase: Phase,
        score: u32,
        bombs: &[Bomb; MAX_BOMBS],
        bullets: &[Bullet; MAX_BULLETS],
        rocket: &Rocket,
        banner: EventBanner,
        alpha: u16,
    ) {
        let gold_ttl = gold_food.map(|g| g.ttl).unwrap_or(0);

        // Recursive or concurrent borrow of the render shadow is a
        // programming bug at the call site (the render closure must not
        // call back into the shadow). The shadow guard surfaces it as a
        // Result instead of a panic so the rest of the renderer can keep
        // going; we just skip this frame and let the recursive borrower
        // release the guard on return.
        let Ok(()) = crate::screen::with_render_shadow_sized(canvas.byte_len(), |shadow| {
            if !self.initialized || phase != self.previous_phase {
                render_smooth_full(
                    canvas, shadow, layout, hard, motion, body, len, food, gold_food, phase, score,
                    bombs, bullets, rocket, banner, alpha,
                );

                if canvas.upload_shadow(shadow).is_ok() && canvas.present().is_ok() {
                    self.presents = self.presents.saturating_add(1);
                }

                self.initialized = true;
                self.previous_phase = phase;
                self.previous_hard = hard;
                self.previous_score = score;
                self.previous_gold_ttl = gold_ttl;
                self.previous_banner = banner;
                self.frames = self.frames.saturating_add(1);
                return;
            }

            // GameOver is static once painted: nothing below it can change,
            // so skip all further framebuffer work for this phase.
            if phase == Phase::GameOver {
                return;
            }

            let hud_dirty = self.previous_hard != hard
                || self.previous_score != score
                || self.previous_gold_ttl != gold_ttl
                || self.previous_banner != banner;

            if hud_dirty {
                render_hud(canvas, shadow, layout, hard, gold_food, score, banner);

                if canvas
                    .upload_shadow_region(shadow, 0, 0, canvas.width(), HUD_HEIGHT)
                    .is_ok()
                    && canvas
                        .present_region(0, 0, canvas.width(), HUD_HEIGHT)
                        .is_ok()
                {
                    self.presents = self.presents.saturating_add(1);
                }

                self.previous_hard = hard;
                self.previous_score = score;
                self.previous_gold_ttl = gold_ttl;
                self.previous_banner = banner;
            }

            render_smooth_board(
                canvas, shadow, layout, motion, body, len, food, gold_food, bombs, bullets, rocket,
                alpha,
            );

            if canvas
                .upload_shadow_region(
                    shadow,
                    layout.board_x,
                    layout.board_y,
                    layout.board_w,
                    layout.board_h,
                )
                .is_ok()
                && canvas
                    .present_region(
                        layout.board_x,
                        layout.board_y,
                        layout.board_w,
                        layout.board_h,
                    )
                    .is_ok()
            {
                self.presents = self.presents.saturating_add(1);
            }

            self.frames = self.frames.saturating_add(1);
        }) else {
            return;
        };
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "renderer boundary mirrors fixed-capacity game state"
)]
fn draw_frame_smooth(
    renderer: &mut Renderer,
    canvas: &Canvas,
    layout: &Layout,
    hard: bool,
    motion: &MotionSnapshot,
    body: &[Point; MAX_LEN],
    len: usize,
    food: Point,
    gold_food: Option<GoldFood>,
    phase: Phase,
    score: u32,
    bombs: &[Bomb; MAX_BOMBS],
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
    banner: EventBanner,
    alpha: u16,
) {
    renderer.draw_smooth(
        canvas, layout, hard, motion, body, len, food, gold_food, phase, score, bombs, bullets,
        rocket, banner, alpha,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "full redraw is reserved for initialization and phase transitions"
)]
fn render_smooth_full(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    hard: bool,
    motion: &MotionSnapshot,
    body: &[Point; MAX_LEN],
    len: usize,
    food: Point,
    gold_food: Option<GoldFood>,
    phase: Phase,
    score: u32,
    bombs: &[Bomb; MAX_BOMBS],
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
    banner: EventBanner,
    alpha: u16,
) {
    let _ = canvas.clear_shadow(shadow, 4, 8, 16);
    render_hud(canvas, shadow, layout, hard, gold_food, score, banner);

    shadow_rect(
        canvas,
        shadow,
        layout.board_x.saturating_sub(4),
        layout.board_y.saturating_sub(4),
        layout.board_w + 8,
        layout.board_h + 8,
        (55, 190, 205),
    );
    shadow_rect(
        canvas,
        shadow,
        layout.board_x.saturating_sub(2),
        layout.board_y.saturating_sub(2),
        layout.board_w + 4,
        layout.board_h + 4,
        (8, 20, 32),
    );

    render_smooth_board(
        canvas, shadow, layout, motion, body, len, food, gold_food, bombs, bullets, rocket, alpha,
    );

    if phase == Phase::GameOver {
        render_game_over_overlay(canvas, shadow, layout, hard);
    }
}

fn render_game_over_overlay(canvas: &Canvas, shadow: &mut [u8], layout: &Layout, hard: bool) {
    let overlay_y = layout.board_y + layout.board_h.saturating_sub(72) / 2;
    shadow_rect(
        canvas,
        shadow,
        layout.board_x,
        overlay_y,
        layout.board_w,
        72,
        (18, 4, 10),
    );
    let lose = if hard {
        "You lost at snake! (HARD)"
    } else {
        "You lost at snake!"
    };
    shadow_text(
        canvas,
        shadow,
        layout.board_x + 24,
        layout.board_y + layout.board_h / 2 - 20,
        lose,
        (255, 120, 120),
    );
    shadow_text(
        canvas,
        shadow,
        layout.board_x + 24,
        layout.board_y + layout.board_h / 2,
        "Enter = play again    Esc = shell",
        (220, 220, 200),
    );
}

/// Repaint the whole board region for a single frame.
///
/// We intentionally redraw every tile rather than diff cell-by-cell: with
/// interpolated motion, sprites occupy sub-cell pixel positions on almost
/// every frame, so a per-cell dirty check would degenerate into "nearly
/// everything is dirty" anyway while adding bookkeeping overhead. A single
/// full-board pass keeps the code simple and is cheap enough at this grid
/// size (32x18 cells) to run every render tick.
#[expect(
    clippy::too_many_arguments,
    reason = "smooth board redraw uses fixed-capacity no_alloc state"
)]
fn render_smooth_board(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    motion: &MotionSnapshot,
    body: &[Point; MAX_LEN],
    len: usize,
    food: Point,
    gold_food: Option<GoldFood>,
    bombs: &[Bomb; MAX_BOMBS],
    bullets: &[Bullet; MAX_BULLETS],
    rocket: &Rocket,
    alpha: u16,
) {
    for y in 0..GRID_H {
        for x in 0..GRID_W {
            render_board_tile(canvas, shadow, layout, x, y);
        }
    }

    // Bomb danger-zone halo, drawn under everything else, active once the
    // fuse is short enough to warrant a warning.
    for bomb in bombs.iter().filter(|bomb| bomb.alive && bomb.fuse <= 4) {
        let radius = match bomb.kind {
            BombKind::Small => BOMB_R_SMALL,
            BombKind::Large => BOMB_R_LARGE,
        };
        for dx in -radius..=radius {
            for dy in -radius..=radius {
                let x = bomb.pos.x as i16 + dx;
                let y = bomb.pos.y as i16 + dy;
                if x >= 0 && x < GRID_W as i16 && y >= 0 && y < GRID_H as i16 {
                    let px = layout.board_x + x as u32 * layout.cell;
                    let py = layout.board_y + y as u32 * layout.cell;
                    let inset = (layout.cell / 4).max(1);
                    shadow_rect(
                        canvas,
                        shadow,
                        px + inset,
                        py + inset,
                        layout.cell.saturating_sub(inset * 2).max(1),
                        layout.cell.saturating_sub(inset * 2).max(1),
                        (120, 30, 30),
                    );
                }
            }
        }
    }

    // Static sprites: food, gold apple, bombs. These occupy exactly one
    // grid cell and never move between logical steps, so no interpolation
    // is needed for them.
    fill_cell_shadow(canvas, shadow, layout, food.x, food.y, (220, 80, 80));

    if let Some(gold) = gold_food {
        let color = if gold.ttl <= 10 && gold.ttl % 2 == 0 {
            (100, 80, 0)
        } else {
            (255, 215, 0)
        };
        fill_cell_shadow(canvas, shadow, layout, gold.pos.x, gold.pos.y, color);
    }

    for bomb in bombs.iter().filter(|bomb| bomb.alive) {
        let color = match (bomb.kind, bomb.fuse <= 3) {
            (BombKind::Small, false) => (60, 60, 70),
            (BombKind::Small, true) => (255, 200, 40),
            (BombKind::Large, false) => (40, 40, 50),
            (BombKind::Large, true) => (255, 80, 40),
        };
        fill_cell_shadow(canvas, shadow, layout, bomb.pos.x, bomb.pos.y, color);
    }

    // Moving sprites: bullets, rocket, snake body. All interpolate from
    // their pre-step position (`motion`) to their post-step position
    // (current state) using this frame's `alpha`. Entities that just spawned
    // this step have no valid "from" position, so they pop in at their
    // final cell instead of animating in from nowhere.
    #[allow(
        clippy::needless_range_loop,
        reason = "fixed-capacity array indexed by `i` for cross-array motion lookup"
    )]
    for i in 0..MAX_BULLETS {
        if !bullets[i].alive {
            continue;
        }
        let from = if motion.bullets[i].alive {
            motion.bullets[i].pos
        } else {
            bullets[i].pos
        };
        fill_bullet_shadow_lerp(canvas, shadow, layout, from, bullets[i].pos, alpha);
    }

    if rocket.alive {
        let from = if motion.rocket.alive {
            motion.rocket.pos
        } else {
            rocket.pos
        };
        fill_cell_shadow_lerp(
            canvas,
            shadow,
            layout,
            from,
            rocket.pos,
            alpha,
            (220, 60, 220),
        );
    }

    // Body first (tail to neck), head last, so the head always renders on
    // top at the point where the snake would otherwise overlap itself.
    for i in (1..len).rev() {
        let from = if i < motion.len {
            motion.body[i]
        } else {
            body[i]
        };
        fill_cell_shadow_lerp(canvas, shadow, layout, from, body[i], alpha, (30, 155, 105));
    }

    if len > 0 {
        let from = if motion.len > 0 {
            motion.body[0]
        } else {
            body[0]
        };
        fill_cell_shadow_lerp(canvas, shadow, layout, from, body[0], alpha, (50, 240, 140));
    }
}

/// Linear interpolation in fixed-point pixel space, `alpha` in
/// [0, INTERP_ONE]. Kept in i64 purely to avoid overflow bookkeeping —
/// board pixel coordinates are always small relative to i64's range.
fn lerp_u32(start: u32, end: u32, alpha: u16) -> u32 {
    let start = start as i64;
    let end = end as i64;
    let alpha = alpha as i64;
    (start + ((end - start) * alpha) / INTERP_ONE as i64) as u32
}

#[allow(
    clippy::too_many_arguments,
    reason = "small framebuffer sprite helper, may grow with future alpha/effect args"
)]
fn fill_cell_shadow_lerp(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    from: Point,
    to: Point,
    alpha: u16,
    color: (u8, u8, u8),
) {
    let inset = (layout.cell / 10).max(1);
    let size = layout.cell.saturating_sub(inset * 2).max(1);

    let sx = layout.board_x + from.x as u32 * layout.cell + inset;
    let sy = layout.board_y + from.y as u32 * layout.cell + inset;
    let ex = layout.board_x + to.x as u32 * layout.cell + inset;
    let ey = layout.board_y + to.y as u32 * layout.cell + inset;

    let px = lerp_u32(sx, ex, alpha);
    let py = lerp_u32(sy, ey, alpha);

    shadow_rect(canvas, shadow, px, py, size, size, color);

    if size >= 8 {
        let highlight = (size / 5).max(2);
        shadow_rect(
            canvas,
            shadow,
            px + inset,
            py + inset,
            highlight,
            highlight,
            (
                color.0.saturating_add(28),
                color.1.saturating_add(28),
                color.2.saturating_add(28),
            ),
        );
    }
}

/// Bullets render smaller than a full cell (they're projectiles, not board
/// occupants), so they get their own centered lerp helper instead of
/// reusing the inset-square logic used for snake/rocket.
fn fill_bullet_shadow_lerp(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    from: Point,
    to: Point,
    alpha: u16,
) {
    let size = (layout.cell / 3).max(1);

    let scx = layout.board_x + from.x as u32 * layout.cell + layout.cell / 2;
    let scy = layout.board_y + from.y as u32 * layout.cell + layout.cell / 2;
    let ecx = layout.board_x + to.x as u32 * layout.cell + layout.cell / 2;
    let ecy = layout.board_y + to.y as u32 * layout.cell + layout.cell / 2;

    let cx = lerp_u32(scx, ecx, alpha);
    let cy = lerp_u32(scy, ecy, alpha);

    let px = cx.saturating_sub(size / 2);
    let py = cy.saturating_sub(size / 2);

    shadow_rect(canvas, shadow, px, py, size, size, (255, 220, 60));
}

/// Base tile background plus the sparse grid lines. Drawn under every
/// sprite on every frame; static sprites and lerped moving sprites are
/// layered on top by the caller.
fn render_board_tile(canvas: &Canvas, shadow: &mut [u8], layout: &Layout, x: usize, y: usize) {
    let px = layout.board_x + x as u32 * layout.cell;
    let py = layout.board_y + y as u32 * layout.cell;

    shadow_rect(
        canvas,
        shadow,
        px,
        py,
        layout.cell,
        layout.cell,
        (7, 14, 24),
    );

    if x > 0 && x.is_multiple_of(4) {
        shadow_rect(canvas, shadow, px, py, 1, layout.cell, (12, 27, 39));
    }
    if y > 0 && y.is_multiple_of(3) {
        shadow_rect(canvas, shadow, px, py, layout.cell, 1, (12, 27, 39));
    }
}

/// Draws a single non-moving sprite centered in its cell. Used for food,
/// the gold apple and bombs — none of which need interpolation.
fn fill_cell_shadow(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    x: u8,
    y: u8,
    color: (u8, u8, u8),
) {
    let inset = (layout.cell / 10).max(1);
    let px = layout.board_x + x as u32 * layout.cell + inset;
    let py = layout.board_y + y as u32 * layout.cell + inset;
    let size = layout.cell.saturating_sub(inset * 2).max(1);
    shadow_rect(canvas, shadow, px, py, size, size, color);
    if size >= 8 {
        let highlight = (size / 5).max(2);
        shadow_rect(
            canvas,
            shadow,
            px + inset,
            py + inset,
            highlight,
            highlight,
            (
                color.0.saturating_add(28),
                color.1.saturating_add(28),
                color.2.saturating_add(28),
            ),
        );
    }
}

fn shadow_rect(
    canvas: &Canvas,
    shadow: &mut [u8],
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    color: (u8, u8, u8),
) {
    let _ = canvas.fill_rect_to_shadow(shadow, x, y, width, height, color.0, color.1, color.2);
}

fn shadow_text(
    canvas: &Canvas,
    shadow: &mut [u8],
    x: u32,
    y: u32,
    text: &str,
    color: (u8, u8, u8),
) {
    let _ = canvas.draw_text_to_shadow(
        shadow,
        x,
        y,
        text,
        color.0,
        color.1,
        color.2,
        TextFont::Tty8x16,
    );
}

fn render_hud(
    canvas: &Canvas,
    shadow: &mut [u8],
    layout: &Layout,
    hard: bool,
    gold_food: Option<GoldFood>,
    score: u32,
    banner: EventBanner,
) {
    shadow_rect(
        canvas,
        shadow,
        0,
        0,
        canvas.width(),
        HUD_HEIGHT,
        (10, 24, 40),
    );
    shadow_rect(
        canvas,
        shadow,
        0,
        HUD_HEIGHT - 2,
        canvas.width(),
        2,
        (40, 150, 180),
    );
    let title = if hard {
        "HuesOS Snake  [HARD]"
    } else {
        "HuesOS Snake"
    };
    shadow_text(canvas, shadow, layout.board_x, 12, title, (200, 230, 255));
    let mut score_buf = [0u8; 24];
    let score_text = format_labeled_u32(&mut score_buf, "Score: ", score);
    shadow_text(
        canvas,
        shadow,
        layout.board_x + 220,
        12,
        score_text,
        (180, 220, 160),
    );
    let help = if hard {
        "WASD move | Esc quit | every 2 apples: random hazard"
    } else {
        "WASD/HJKL move | Esc quit | try: snake hard"
    };
    shadow_text(canvas, shadow, layout.board_x, 28, help, (140, 160, 180));
    let banner_text = match banner {
        EventBanner::None => "",
        EventBanner::Bombs => "!! BOMBS INCOMING !!",
        EventBanner::Ak => "!! AK BURST !!",
        EventBanner::Rocket => "!! HOMING ROCKET !!",
    };
    shadow_text(
        canvas,
        shadow,
        layout.board_x + 320,
        12,
        banner_text,
        (255, 180, 80),
    );
    if let Some(gold) = gold_food {
        let mut gold_buf = [0u8; 24];
        let gold_text = format_labeled_u32(&mut gold_buf, "Gold Apple: ", gold.ttl);
        shadow_text(
            canvas,
            shadow,
            layout.board_x + 340,
            28,
            gold_text,
            (255, 215, 0),
        );
    }
}

/// Write `"<label><value>"` into `buf` and return the UTF-8 slice.
/// no_std / no_alloc friendly — used for HUD text on the framebuffer.
fn format_labeled_u32<'a>(buf: &'a mut [u8], label: &str, mut value: u32) -> &'a str {
    let mut i = 0;
    for &c in label.as_bytes() {
        if i < buf.len() {
            buf[i] = c;
            i += 1;
        }
    }
    if value == 0 {
        if i < buf.len() {
            buf[i] = b'0';
            i += 1;
        }
    } else {
        let mut tmp = [0u8; 10];
        let mut n = 0;
        while value > 0 && n < tmp.len() {
            tmp[n] = b'0' + (value % 10) as u8;
            value /= 10;
            n += 1;
        }
        while n > 0 && i < buf.len() {
            n -= 1;
            buf[i] = tmp[n];
            i += 1;
        }
    }
    core::str::from_utf8(&buf[..i]).unwrap_or("?")
}
