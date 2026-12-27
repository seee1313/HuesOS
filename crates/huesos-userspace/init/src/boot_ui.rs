//! Boot presentation: owns the splash, the stage table, and the
//! service-message plumbing that drives them.
//!
//! Keeping this beside `main` rather than inside it means the boot
//! sequence reads as a list of stages instead of a list of framebuffer
//! calls, and the splash can be absent (serial-only boot) without every
//! call site testing for it.

use crate::log::InitLogger;
use crate::splash::{state_marker, unit_name, Splash, TICKS_PER_SEC};
use huesos_bootux::config::InitConfig;
use huesos_bootux::paint::{push_number, push_text};
use huesos_bootux::progress::{parse_report, BootProgress, ServiceReport, StageState};
use libcanvas::{Channel, ErrorCode};

/// Cooperative poll budget per ready-wait, retained as a backstop for
/// the case where the clock is unavailable and the wall-clock deadline
/// cannot be armed. Without it a dead peer plus a broken clock would
/// park the boot forever.
const POLL_BUDGET: u32 = 200_000;

/// What the boot loop is currently blocked on.
#[derive(Clone, Copy)]
enum WaitTarget {
    /// `wait_ready` for one stage's `name:ready`.
    Ready { index: usize, timeout_secs: u32 },
    /// `drain`: every stage still unsettled.
    Drain,
}

/// A wait in progress: what, since when, and how far the periodic
/// "still waiting" log line has been announced.
struct WaitState {
    target: WaitTarget,
    since: Option<u64>,
    announced: u32,
}

/// Boot-time UI state.
pub struct BootUi {
    progress: BootProgress,
    splash: Option<Splash>,
    /// Mirror technical log lines to the framebuffer console.
    pub log_screen: bool,
    /// Set while init blocks in `wait_ready`/`drain`; rendered as the
    /// splash's "init waiting for ..." status line.
    wait: Option<WaitState>,
}

impl BootUi {
    pub fn new(config: &InitConfig, logger: &mut InitLogger) -> Self {
        let progress = BootProgress::from_config(config);
        let splash = if config.splash {
            Splash::new(config)
        } else {
            None
        };
        match (&splash, config.splash) {
            (Some(splash), _) => {
                crate::init_logln!(
                    logger,
                    "[init] splash: {}x{}, {} stages",
                    splash.width(),
                    splash.height(),
                    progress.stages().len()
                );
            }
            (None, true) => {
                // Requested but unavailable: say so, and make sure the
                // operator is not left with a blank screen.
                crate::init_logln!(logger, "[init] splash unavailable; falling back to log");
            }
            (None, false) => {
                crate::init_logln!(logger, "[init] splash disabled by configuration");
            }
        }
        let log_screen = config.log_screen || splash.is_none();
        Self {
            progress,
            splash,
            log_screen,
            wait: None,
        }
    }

    fn now(&self) -> Option<u64> {
        libcanvas::system::monotonic_ticks().ok()
    }

    /// Begin a stage by id. Unknown ids are ignored so a build with a
    /// trimmed stage table still boots.
    pub fn begin(&mut self, id: &[u8], logger: &mut InitLogger) {
        let Some(index) = self.progress.index_of(id) else {
            return;
        };
        let tick = self.now();
        self.progress.start(index, tick);
        let label = self.progress.stages()[index].label;
        crate::init_logln!(
            logger,
            "[init] stage {} start: {}",
            ascii(id),
            label.as_str()
        );
        self.render();
    }

    /// Mark a stage finished with an explicit outcome.
    pub fn end(&mut self, id: &[u8], state: StageState, logger: &mut InitLogger) {
        let Some(index) = self.progress.index_of(id) else {
            return;
        };
        self.progress.finish(index, state);
        // The waited-for stage settled (or everything did): stop
        // reporting a wait. Other stages ending while we wait for a
        // different one must NOT clear it.
        let waited = matches!(
            self.wait,
            Some(WaitState {
                target: WaitTarget::Ready {
                    index: waiting_on,
                    ..
                },
                ..
            }) if waiting_on == index
        );
        if waited || self.progress.all_settled() {
            self.wait = None;
        }
        crate::init_logln!(
            logger,
            "[init] stage {} {}",
            ascii(id),
            match state {
                StageState::Done => "ok",
                StageState::Failed => "FAILED",
                StageState::Degraded => "degraded",
                StageState::Skipped => "skipped",
                _ => "?",
            }
        );
        self.render();
        if state == StageState::Failed {
            if let Some(splash) = self.splash.as_mut() {
                splash.render_failure(&self.progress);
            }
        }
    }

    /// Report intra-stage progress for the stage init is running
    /// itself.
    ///
    /// Stages driven by another process advance when that process
    /// sends `name:progress:NN`. The self-test stage has no such peer —
    /// init *is* the peer — so it reports its own steps. Without this
    /// the longest single stage of the boot showed a motionless bar and
    /// then jumped, which is precisely the behaviour the weighting was
    /// introduced to avoid.
    pub fn step(&mut self, id: &[u8], percent: u8) {
        self.report(id, percent);
    }

    /// Record progress for `id`, starting the stage if a report
    /// arrives before init formally began it.
    ///
    /// Auto-start matters for stages another process drives: the first
    /// thing init hears about the Hxfs mount may be `storage:progress`,
    /// and a report for a stage still marked pending would otherwise be
    /// dropped by `report_progress`.
    fn report(&mut self, id: &[u8], percent: u8) {
        let Some(index) = self.progress.index_of(id) else {
            return;
        };
        if self.progress.stages()[index].state == StageState::Pending {
            let tick = self.now();
            self.progress.start(index, tick);
        }
        self.progress.report_progress(index, percent);
        self.render();
    }

    pub fn render(&mut self) {
        let mut status_buf = [0u8; 176];
        let status = self.format_wait(&mut status_buf);
        if let Some(splash) = self.splash.as_mut() {
            splash.render(&mut self.progress, status);
        }
    }

    /// Wait for `name:ready` on `channel`, advancing the bar on any
    /// `name:progress:NN` that arrives first.
    ///
    /// Returns the stage outcome. A stage that exceeds its configured
    /// deadline is reported `Failed` and the boot continues: a missing
    /// optional service is not a reason to refuse to boot, but it must
    /// not be silent either.
    pub fn wait_ready(
        &mut self,
        id: &[u8],
        channel: &Channel,
        logger: &mut InitLogger,
    ) -> StageState {
        let Some(index) = self.progress.index_of(id) else {
            return StageState::Skipped;
        };
        let ticks_per_sec = TICKS_PER_SEC;
        let timeout_secs = self.progress.stages()[index].timeout_secs;
        self.wait = Some(WaitState {
            target: WaitTarget::Ready {
                index,
                timeout_secs,
            },
            since: self.now(),
            announced: 0,
        });
        self.log_wait_target(logger);
        let mut buf = [0u8; 64];
        let mut spins: u32 = 0;
        loop {
            match channel.read_into(&mut buf) {
                Ok(n) => match parse_report(&buf[..n]) {
                    // Reports are routed by the name the service sends,
                    // not by the stage init happens to be waiting on. A
                    // single bootstrap channel carries traffic for
                    // several stages: DriverManager owns the NVMe and
                    // Hxfs bring-up, so `storage:progress:NN` arrives on
                    // the same channel init is using to wait for
                    // `driver-manager:ready`. Matching on the waited-for
                    // stage would drop exactly the reports that describe
                    // the longest part of the boot.
                    ServiceReport::Ready { name } if name == id => {
                        self.end(id, StageState::Done, logger);
                        return StageState::Done;
                    }
                    ServiceReport::Skipped { name } if name == id => {
                        self.end(id, StageState::Skipped, logger);
                        return StageState::Skipped;
                    }
                    ServiceReport::Degraded { name } if name == id => {
                        // A real answer, not a failure: the service is
                        // up with reduced function. Settle the stage so
                        // the boot proceeds, but record it honestly.
                        self.end(id, StageState::Degraded, logger);
                        return StageState::Degraded;
                    }
                    ServiceReport::Ready { name } => {
                        self.end(name, StageState::Done, logger);
                    }
                    ServiceReport::Skipped { name } => {
                        self.end(name, StageState::Skipped, logger);
                    }
                    ServiceReport::Degraded { name } => {
                        self.end(name, StageState::Degraded, logger);
                    }
                    ServiceReport::Progress { name, percent } => {
                        self.report(name, percent);
                    }
                    ServiceReport::Other => {
                        let text = core::str::from_utf8(&buf[..n]).unwrap_or("<non-utf8>");
                        crate::init_logln!(logger, "[init] {} says {}", ascii(id), text);
                    }
                },
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    let item = [libcanvas::WaitItem::new(
                        channel.handle().raw(),
                        libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED,
                        0,
                    )];
                    if libcanvas::wait_any(&item, 1).is_err() && (spins & 63) == 63 {
                        libcanvas::process::yield_now();
                    }
                    if (spins & 3) == 0 {
                        self.render();
                    }
                }
                Err(error) => {
                    crate::init_logln!(
                        logger,
                        "[init] {} bootstrap read failed: {}",
                        ascii(id),
                        error.as_str()
                    );
                    self.end(id, StageState::Failed, logger);
                    return StageState::Failed;
                }
            }

            spins = spins.saturating_add(1);
            self.announce_wait(logger);
            if let Some(now) = self.now() {
                if self.progress.expired(index, now, ticks_per_sec) {
                    crate::init_logln!(
                        logger,
                        "[init] {} did not report ready within {}s",
                        ascii(id),
                        self.progress.stages()[index].timeout_secs
                    );
                    self.end(id, StageState::Failed, logger);
                    return StageState::Failed;
                }
            } else if spins >= POLL_BUDGET {
                // Clock unavailable: fall back to the spin budget rather
                // than waiting forever.
                crate::init_logln!(
                    logger,
                    "[init] {} ready-wait exhausted (no clock)",
                    ascii(id)
                );
                self.end(id, StageState::Failed, logger);
                return StageState::Failed;
            }
        }
    }

    /// Pump `channel` until every stage has settled or their deadlines
    /// expire.
    ///
    /// Stages another process drives finish after init has run out of
    /// its own work. Without this the boot would reach the framebuffer
    /// handoff with the storage stage still open, and the last thing on
    /// screen would be a bar frozen mid-way — the failure mode this
    /// whole design exists to avoid.
    pub fn drain(&mut self, channel: &Channel, logger: &mut InitLogger) {
        let mut buf = [0u8; 64];
        let mut spins: u32 = 0;
        self.wait = Some(WaitState {
            target: WaitTarget::Drain,
            since: self.now(),
            announced: 0,
        });
        self.log_wait_target(logger);
        while !self.progress.all_settled() {
            match channel.read_into(&mut buf) {
                Ok(n) => match parse_report(&buf[..n]) {
                    ServiceReport::Ready { name } => self.end(name, StageState::Done, logger),
                    ServiceReport::Skipped { name } => self.end(name, StageState::Skipped, logger),
                    ServiceReport::Degraded { name } => {
                        self.end(name, StageState::Degraded, logger)
                    }
                    ServiceReport::Progress { name, percent } => self.report(name, percent),
                    ServiceReport::Other => {
                        let text = core::str::from_utf8(&buf[..n]).unwrap_or("<non-utf8>");
                        crate::init_logln!(logger, "[init] says {}", text);
                    }
                },
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    let item = [libcanvas::WaitItem::new(
                        channel.handle().raw(),
                        libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED,
                        0,
                    )];
                    if libcanvas::wait_any(&item, 1).is_err() && (spins & 63) == 63 {
                        libcanvas::process::yield_now();
                    }
                    if (spins & 3) == 0 {
                        self.render();
                    }
                }
                Err(error) => {
                    crate::init_logln!(logger, "[init] drain read failed: {}", error.as_str());
                    return;
                }
            }

            spins = spins.saturating_add(1);
            self.announce_wait(logger);
            match self.now() {
                Some(now) => {
                    // Expire whatever is still outstanding, each against
                    // its own configured deadline.
                    for index in 0..self.progress.stages().len() {
                        if self.progress.expired(index, now, TICKS_PER_SEC) {
                            let id = self.progress.stages()[index].id;
                            crate::init_logln!(
                                logger,
                                "[init] {} did not report ready within {}s",
                                id.as_str(),
                                self.progress.stages()[index].timeout_secs
                            );
                            self.end(id.as_bytes(), StageState::Failed, logger);
                        }
                    }
                    // A stage still Pending here was declared by config
                    // but never begun. Init's launch phase is over by
                    // the time drain runs, so nothing will ever start
                    // it — and deadline expiry only applies to Running
                    // stages, so without settling it here the drain
                    // would spin forever on a stage nobody is driving.
                    let any_running = self
                        .progress
                        .stages()
                        .iter()
                        .any(|stage| stage.state == StageState::Running);
                    if !any_running {
                        for index in 0..self.progress.stages().len() {
                            if matches!(self.progress.stages()[index].state, StageState::Pending) {
                                let id = self.progress.stages()[index].id;
                                self.end(id.as_bytes(), StageState::Skipped, logger);
                            }
                        }
                    }
                }
                None if spins >= POLL_BUDGET => {
                    crate::init_logln!(logger, "[init] drain exhausted (no clock)");
                    return;
                }
                None => {}
            }
        }
    }

    /// Final frame plus a one-line summary on UART.
    pub fn finish(&mut self, logger: &mut InitLogger) {
        self.wait = None;
        // Anything still pending never ran; credit it as skipped so the
        // bar completes rather than freezing just short of full.
        for index in 0..self.progress.stages().len() {
            if matches!(
                self.progress.stages()[index].state,
                StageState::Pending | StageState::Running
            ) {
                self.progress.finish(index, StageState::Skipped);
            }
        }
        if let Some(splash) = self.splash.as_mut() {
            splash.finish(&mut self.progress);
        }
        for stage in self.progress.stages() {
            crate::init_logln!(
                logger,
                "[init] stage summary {} {}",
                state_marker(stage.state),
                stage.id.as_str()
            );
        }
        // Report degradation distinctly. Saying "all ok" when a service
        // came up without its keyboard would be the kind of summary
        // that trains people to ignore summaries.
        let verdict = if self.progress.any_failed() {
            "with failures"
        } else if self.progress.any_degraded() {
            "degraded"
        } else {
            "all ok"
        };
        crate::init_logln!(logger, "[init] boot stages complete: {}", verdict);
    }

    pub fn any_failed(&self) -> bool {
        self.progress.any_failed()
    }

    /// The splash status line describing what init is blocked on, e.g.
    /// `init waiting for: HuesOS Storage Service (12s)` — the whole
    /// point of which is that a waiting boot *says whom it waits for*.
    fn format_wait<'a>(&self, out: &'a mut [u8]) -> Option<&'a str> {
        let target = self.wait.as_ref()?.target;
        let elapsed = match (self.wait.as_ref()?.since, self.now()) {
            (Some(since), Some(now)) => Some(now.saturating_sub(since) / TICKS_PER_SEC),
            _ => None,
        };
        let mut written = 0usize;
        match target {
            WaitTarget::Ready {
                index,
                timeout_secs,
            } => {
                push_text(out, &mut written, "init waiting for ");
                push_text(out, &mut written, unit_name(&self.progress.stages()[index]));
                push_text(out, &mut written, " (");
                if let Some(secs) = elapsed {
                    push_number(out, &mut written, secs);
                    push_text(out, &mut written, "s / timeout ");
                } else {
                    push_text(out, &mut written, "timeout ");
                }
                push_number(out, &mut written, u64::from(timeout_secs));
                push_text(out, &mut written, "s)");
            }
            WaitTarget::Drain => {
                push_text(out, &mut written, "init waiting for:");
                let mut any = false;
                for stage in self.progress.stages() {
                    if stage.state == StageState::Running {
                        push_text(out, &mut written, if any { ", " } else { " " });
                        push_text(out, &mut written, unit_name(stage));
                        any = true;
                    }
                }
                if !any {
                    push_text(out, &mut written, " outstanding stages");
                }
                if let Some(secs) = elapsed {
                    push_text(out, &mut written, " (");
                    push_number(out, &mut written, secs);
                    push_text(out, &mut written, "s)");
                }
            }
        }
        if written == 0 {
            None
        } else {
            core::str::from_utf8(&out[..written]).ok()
        }
    }

    /// Log what init is waiting for the moment the wait starts.
    fn log_wait_target(&self, logger: &mut InitLogger) {
        match self.wait.as_ref().map(|wait| wait.target) {
            Some(WaitTarget::Ready {
                index,
                timeout_secs,
            }) => {
                let id = self.progress.stages()[index].id.as_str();
                crate::init_logln!(
                    logger,
                    "[init] waiting for {}:ready (timeout {}s)",
                    id,
                    timeout_secs
                );
            }
            Some(WaitTarget::Drain) => {
                crate::init_logln!(logger, "[init] drain: waiting for outstanding stages");
                for stage in self.progress.stages() {
                    if stage.state == StageState::Running {
                        crate::init_logln!(logger, "[init]   pending: {}", stage.id.as_str());
                    }
                }
            }
            None => {}
        }
    }

    /// Every ten seconds of a wait, repeat it to the log so a serial
    /// console shows the stall even without the splash.
    fn announce_wait(&mut self, logger: &mut InitLogger) {
        let Some(target) = self.wait.as_ref().map(|wait| wait.target) else {
            return;
        };
        let Some(since) = self.wait.as_ref().and_then(|wait| wait.since) else {
            return;
        };
        let Some(now) = self.now() else {
            return;
        };
        let secs = now.saturating_sub(since) / TICKS_PER_SEC;
        {
            let Some(wait) = self.wait.as_mut() else {
                return;
            };
            if secs < u64::from(wait.announced) + 10 {
                return;
            }
            wait.announced = u32::try_from(secs).unwrap_or(u32::MAX);
        }
        match target {
            WaitTarget::Ready {
                index,
                timeout_secs,
            } => {
                let id = self.progress.stages()[index].id.as_str();
                crate::init_logln!(
                    logger,
                    "[init] still waiting for {}:ready ({}s / timeout {}s)",
                    id,
                    secs,
                    timeout_secs
                );
            }
            WaitTarget::Drain => {
                crate::init_logln!(logger, "[init] still waiting ({}s):", secs);
                for stage in self.progress.stages() {
                    if stage.state == StageState::Running {
                        crate::init_logln!(logger, "[init]   pending: {}", stage.id.as_str());
                    }
                }
            }
        }
    }
}

fn ascii(id: &[u8]) -> &str {
    core::str::from_utf8(id).unwrap_or("<non-utf8>")
}
