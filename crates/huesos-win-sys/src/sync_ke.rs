//! Virtual `IRQL`, spinlocks, events, fast mutexes, semaphores, push locks,
//! timers, and deterministic DPC queues inside `driver-host-win64`.
//!
//! Host CPU interrupts are **never** disabled: all `KIRQL` transitions stay
//! strictly virtualized inside the sandbox's `SyntheticKpcr64`.

use huesos_pe::sys_abi::{
    DISPATCH_LEVEL, HIGH_LEVEL, PASSIVE_LEVEL, STATUS_SUCCESS, STATUS_TIMEOUT,
};

pub const MAX_EVENTS: usize = 32;
pub const MAX_TIMERS: usize = 16;
pub const MAX_DPCS: usize = 32;
pub const MAX_STALL_MICROSECONDS: u64 = 10_000;

/// DPC callback token invoked deterministically when the host drains its queue.
pub type DpcCallback = fn(dpc_id: usize, ctx: u64, arg1: u64, arg2: u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Notification,
    Synchronization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KEvent {
    pub active: bool,
    pub kind: EventKind,
    pub signaled: bool,
}

impl KEvent {
    pub const EMPTY: Self = Self {
        active: false,
        kind: EventKind::Notification,
        signaled: false,
    };
}

/// Fast mutex (`FAST_MUTEX`) tracking ownership and saved virtual IRQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastMutex {
    pub locked: bool,
    pub saved_irql: u8,
}

impl FastMutex {
    pub const fn new() -> Self {
        Self {
            locked: false,
            saved_irql: PASSIVE_LEVEL,
        }
    }
}

impl Default for FastMutex {
    fn default() -> Self {
        Self::new()
    }
}

/// Counting semaphore (`KSEMAPHORE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KSemaphore {
    pub count: i32,
    pub limit: i32,
}

impl KSemaphore {
    pub const fn new(initial: i32, limit: i32) -> Self {
        Self {
            count: initial,
            limit,
        }
    }

    pub fn release(&mut self, adjustment: i32) -> Option<i32> {
        let prev = self.count;
        let next = prev.checked_add(adjustment)?;
        if next > self.limit || adjustment < 0 {
            return None;
        }
        self.count = next;
        Some(prev)
    }

    pub fn try_acquire(&mut self) -> bool {
        if self.count > 0 {
            self.count -= 1;
            true
        } else {
            false
        }
    }
}

/// Modern Win10/11 push lock (`EX_PUSH_LOCK`) supporting shared or exclusive mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushLock {
    exclusive: bool,
    shared_readers: u32,
}

impl PushLock {
    pub const fn new() -> Self {
        Self {
            exclusive: false,
            shared_readers: 0,
        }
    }

    pub fn acquire_exclusive(&mut self) -> bool {
        if self.exclusive || self.shared_readers > 0 {
            return false;
        }
        self.exclusive = true;
        true
    }

    pub fn release_exclusive(&mut self) -> bool {
        if !self.exclusive {
            return false;
        }
        self.exclusive = false;
        true
    }

    pub fn acquire_shared(&mut self) -> bool {
        if self.exclusive {
            return false;
        }
        self.shared_readers = self.shared_readers.saturating_add(1);
        true
    }

    pub fn release_shared(&mut self) -> bool {
        if self.shared_readers == 0 {
            return false;
        }
        self.shared_readers -= 1;
        true
    }
}

impl Default for PushLock {
    fn default() -> Self {
        Self::new()
    }
}

/// Kernel spinlock (`KSPIN_LOCK`) modeled over virtual `DISPATCH_LEVEL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KSpinLock {
    pub locked: bool,
}

impl KSpinLock {
    pub const fn new() -> Self {
        Self { locked: false }
    }
}

impl Default for KSpinLock {
    fn default() -> Self {
        Self::new()
    }
}

/// DPC importance level (`KDPC_IMPORTANCE`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpcImportance {
    Low = 0,
    Medium = 1,
    High = 2,
}

#[derive(Debug, Clone, Copy)]
pub struct KDpc {
    pub active: bool,
    pub queued: bool,
    pub importance: DpcImportance,
    pub target_cpu: u32,
    pub callback: Option<DpcCallback>,
    pub context: u64,
    pub arg1: u64,
    pub arg2: u64,
}

impl KDpc {
    pub const EMPTY: Self = Self {
        active: false,
        queued: false,
        importance: DpcImportance::Medium,
        target_cpu: 0,
        callback: None,
        context: 0,
        arg1: 0,
        arg2: 0,
    };
}

#[derive(Debug, Clone, Copy)]
pub struct KTimer {
    pub active: bool,
    pub armed: bool,
    pub due_tick: u64,
    pub period_ticks: u64,
    pub signaled: bool,
    pub dpc_id: Option<usize>,
}

impl KTimer {
    pub const EMPTY: Self = Self {
        active: false,
        armed: false,
        due_tick: 0,
        period_ticks: 0,
        signaled: false,
        dpc_id: None,
    };
}

/// Errors returned by virtual `Ke*` synchronization/scheduler helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncError {
    InvalidIrqlTransition,
    TableFull,
    InvalidHandle,
    AlreadyLocked,
    NotLocked,
}

/// Per-sandbox virtual scheduler/IRQL/DPC/timer state.
pub struct KeState {
    pub irql: u8,
    pub critical_region_depth: u32,
    pub now_ticks: u64,
    pub stall_total_us: u64,
    pub events: [KEvent; MAX_EVENTS],
    pub timers: [KTimer; MAX_TIMERS],
    pub dpcs: [KDpc; MAX_DPCS],
    dpc_queue: [usize; MAX_DPCS],
    dpc_head: usize,
    dpc_tail: usize,
    dpc_len: usize,
}

impl KeState {
    pub const fn new() -> Self {
        Self {
            irql: PASSIVE_LEVEL,
            critical_region_depth: 0,
            now_ticks: 0,
            stall_total_us: 0,
            events: [KEvent::EMPTY; MAX_EVENTS],
            timers: [KTimer::EMPTY; MAX_TIMERS],
            dpcs: [KDpc::EMPTY; MAX_DPCS],
            dpc_queue: [0; MAX_DPCS],
            dpc_head: 0,
            dpc_tail: 0,
            dpc_len: 0,
        }
    }

    pub const fn ke_get_current_irql(&self) -> u8 {
        self.irql
    }

    pub fn ke_raise_irql(&mut self, new_irql: u8) -> Result<u8, SyncError> {
        if new_irql < self.irql || new_irql > HIGH_LEVEL {
            return Err(SyncError::InvalidIrqlTransition);
        }
        let old = self.irql;
        self.irql = new_irql;
        Ok(old)
    }

    pub fn ke_lower_irql(&mut self, new_irql: u8) -> Result<(), SyncError> {
        if new_irql > self.irql {
            return Err(SyncError::InvalidIrqlTransition);
        }
        self.irql = new_irql;
        Ok(())
    }

    pub fn ke_raise_irql_to_dpc_level(&mut self) -> Result<u8, SyncError> {
        let target = if self.irql > DISPATCH_LEVEL {
            self.irql
        } else {
            DISPATCH_LEVEL
        };
        self.ke_raise_irql(target)
    }

    pub fn ke_acquire_spin_lock(&mut self, lock: &mut KSpinLock) -> Result<u8, SyncError> {
        if lock.locked {
            return Err(SyncError::AlreadyLocked);
        }
        let old = self.ke_raise_irql_to_dpc_level()?;
        lock.locked = true;
        Ok(old)
    }

    pub fn ke_release_spin_lock(
        &mut self,
        lock: &mut KSpinLock,
        old_irql: u8,
    ) -> Result<(), SyncError> {
        if !lock.locked {
            return Err(SyncError::NotLocked);
        }
        lock.locked = false;
        self.ke_lower_irql(old_irql)
    }

    pub fn ke_enter_critical_region(&mut self) {
        self.critical_region_depth = self.critical_region_depth.saturating_add(1);
    }

    pub fn ke_leave_critical_region(&mut self) {
        self.critical_region_depth = self.critical_region_depth.saturating_sub(1);
    }

    /// Bounded microsecond stall cap preventing CPU starvation by buggy `.sys`.
    pub fn ke_stall_execution_processor(&mut self, microseconds: u64) -> u64 {
        let clamped = microseconds.min(MAX_STALL_MICROSECONDS);
        self.stall_total_us = self.stall_total_us.saturating_add(clamped);
        clamped
    }

    pub fn ke_initialize_event(
        &mut self,
        kind: EventKind,
        initial: bool,
    ) -> Result<usize, SyncError> {
        let idx = self
            .events
            .iter()
            .position(|e| !e.active)
            .ok_or(SyncError::TableFull)?;
        self.events[idx] = KEvent {
            active: true,
            kind,
            signaled: initial,
        };
        Ok(idx)
    }

    pub fn ke_set_event(&mut self, id: usize) -> Result<bool, SyncError> {
        let ev = self.events.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !ev.active {
            return Err(SyncError::InvalidHandle);
        }
        let prev = ev.signaled;
        ev.signaled = true;
        Ok(prev)
    }

    pub fn ke_reset_event(&mut self, id: usize) -> Result<bool, SyncError> {
        let ev = self.events.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !ev.active {
            return Err(SyncError::InvalidHandle);
        }
        let prev = ev.signaled;
        ev.signaled = false;
        Ok(prev)
    }

    pub fn ke_wait_for_single_event(&mut self, id: usize) -> Result<i32, SyncError> {
        let ev = self.events.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !ev.active {
            return Err(SyncError::InvalidHandle);
        }
        if !ev.signaled {
            return Ok(STATUS_TIMEOUT);
        }
        if ev.kind == EventKind::Synchronization {
            ev.signaled = false;
        }
        Ok(STATUS_SUCCESS)
    }

    pub fn ke_initialize_dpc(
        &mut self,
        callback: DpcCallback,
        context: u64,
    ) -> Result<usize, SyncError> {
        let idx = self
            .dpcs
            .iter()
            .position(|d| !d.active)
            .ok_or(SyncError::TableFull)?;
        self.dpcs[idx] = KDpc {
            active: true,
            queued: false,
            importance: DpcImportance::Medium,
            target_cpu: 0,
            callback: Some(callback),
            context,
            arg1: 0,
            arg2: 0,
        };
        Ok(idx)
    }

    pub fn ke_insert_queue_dpc(
        &mut self,
        id: usize,
        arg1: u64,
        arg2: u64,
    ) -> Result<bool, SyncError> {
        let dpc = self.dpcs.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !dpc.active {
            return Err(SyncError::InvalidHandle);
        }
        if dpc.queued || self.dpc_len >= MAX_DPCS {
            return Ok(false);
        }
        dpc.queued = true;
        dpc.arg1 = arg1;
        dpc.arg2 = arg2;
        self.dpc_queue[self.dpc_tail] = id;
        self.dpc_tail = (self.dpc_tail + 1) % MAX_DPCS;
        self.dpc_len += 1;
        Ok(true)
    }

    pub fn ke_remove_queue_dpc(&mut self, id: usize) -> Result<bool, SyncError> {
        let dpc = self.dpcs.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !dpc.active {
            return Err(SyncError::InvalidHandle);
        }
        if !dpc.queued {
            return Ok(false);
        }
        dpc.queued = false;
        Ok(true)
    }

    pub fn dpc_queue_depth(&self) -> usize {
        self.dpc_len
    }

    /// Execute all queued DPCs deterministically at virtual `DISPATCH_LEVEL`.
    pub fn ke_flush_queued_dpcs(&mut self) -> usize {
        let mut ran = 0usize;
        let saved = self.irql;
        if self.irql < DISPATCH_LEVEL {
            self.irql = DISPATCH_LEVEL;
        }
        while self.dpc_len > 0 {
            let id = self.dpc_queue[self.dpc_head];
            self.dpc_head = (self.dpc_head + 1) % MAX_DPCS;
            self.dpc_len -= 1;
            let (cb, ctx, a1, a2) = {
                let dpc = &mut self.dpcs[id];
                if !dpc.active || !dpc.queued {
                    continue;
                }
                dpc.queued = false;
                (dpc.callback, dpc.context, dpc.arg1, dpc.arg2)
            };
            if let Some(func) = cb {
                func(id, ctx, a1, a2);
                ran += 1;
            }
        }
        self.irql = saved;
        ran
    }

    pub fn ke_initialize_timer(&mut self) -> Result<usize, SyncError> {
        let idx = self
            .timers
            .iter()
            .position(|t| !t.active)
            .ok_or(SyncError::TableFull)?;
        self.timers[idx] = KTimer {
            active: true,
            armed: false,
            due_tick: 0,
            period_ticks: 0,
            signaled: false,
            dpc_id: None,
        };
        Ok(idx)
    }

    pub fn ke_set_timer_ex(
        &mut self,
        id: usize,
        due_delta: u64,
        period_ticks: u64,
        dpc_id: Option<usize>,
    ) -> Result<bool, SyncError> {
        let now = self.now_ticks;
        let t = self.timers.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !t.active {
            return Err(SyncError::InvalidHandle);
        }
        let was_armed = t.armed;
        t.armed = true;
        t.signaled = false;
        t.due_tick = now.saturating_add(due_delta);
        t.period_ticks = period_ticks;
        t.dpc_id = dpc_id;
        Ok(was_armed)
    }

    pub fn ke_cancel_timer(&mut self, id: usize) -> Result<bool, SyncError> {
        let t = self.timers.get_mut(id).ok_or(SyncError::InvalidHandle)?;
        if !t.active {
            return Err(SyncError::InvalidHandle);
        }
        let was = t.armed;
        t.armed = false;
        Ok(was)
    }

    /// Advance synthetic monotonic ticks, firing any due timers and queuing DPCs.
    pub fn advance_ticks(&mut self, delta: u64) -> usize {
        self.now_ticks = self.now_ticks.saturating_add(delta);
        let now = self.now_ticks;
        let mut to_queue: [Option<usize>; MAX_TIMERS] = [None; MAX_TIMERS];
        let mut fired = 0usize;
        for (i, t) in self.timers.iter_mut().enumerate() {
            if t.active && t.armed && now >= t.due_tick {
                t.signaled = true;
                fired += 1;
                to_queue[i] = t.dpc_id;
                if t.period_ticks > 0 {
                    t.due_tick = now.saturating_add(t.period_ticks);
                } else {
                    t.armed = false;
                }
            }
        }
        for dpc_id in to_queue.into_iter().flatten() {
            let _ = self.ke_insert_queue_dpc(dpc_id, now, 0);
        }
        fired
    }
}

impl Default for KeState {
    fn default() -> Self {
        Self::new()
    }
}
