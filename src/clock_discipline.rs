use std::sync::Arc;
use std::time::Instant;

use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use rtime_core::clock::{Clock, LeapIndicator};
use rtime_core::servo::{PiServo, ServoAction, ServoConfig};
use rtime_core::steps::StepLedger;
use rtime_core::timestamp::NtpDuration;
use rtime_metrics::instruments;

use crate::measurement::SelectedOffset;

/// Why the discipline task stopped.
#[derive(Debug)]
pub enum DisciplineExit {
    /// Shutdown was requested; nothing is wrong.
    Shutdown,
    /// The panic clamp rejected `rejects` consecutive offsets, the last one
    /// being `last_offset_ns`. The clock is stranded out of range and the
    /// daemon should exit so its supervisor restarts it with the
    /// `allow_initial_step` bypass armed.
    PanicStranded { rejects: u32, last_offset_ns: i64 },
}

/// Async task that disciplines the system clock based on offset measurements.
///
/// Receives [`SelectedOffset`]s from the selection task via a watch channel,
/// feeds them into the PI servo, and applies the resulting actions to the clock.
/// Every step it applies is recorded in `step_tx` so the selection loop can
/// reconcile measurements taken before the clock moved (see
/// [`rtime_core::steps`]).
///
/// When the clock is not adjustable (no CAP_SYS_TIME), offsets are logged but
/// no adjustments are made.
///
/// `panic_restart_after` > 0 makes the task return
/// [`DisciplineExit::PanicStranded`] once that many consecutive offsets have
/// been refused by the panic clamp; `0` keeps the old behaviour of logging
/// forever.
pub async fn run_clock_discipline(
    clock: Arc<dyn Clock>,
    mut offset_rx: watch::Receiver<Option<SelectedOffset>>,
    step_tx: watch::Sender<StepLedger>,
    config: ServoConfig,
    panic_restart_after: u32,
    mut shutdown: watch::Receiver<bool>,
    metrics_enabled: bool,
) -> DisciplineExit {
    let mut servo = PiServo::new(config);
    // When the servo last took a sample: it integrates over the real interval
    // between offsets, which depends on how many sources there are and how
    // often they answer, not on a nominal poll interval.
    let mut last_sample: Option<Instant> = None;

    // Leap second currently armed in the kernel by us.
    let mut armed_leap = LeapIndicator::NoWarning;

    if !clock.is_adjustable() {
        info!("Clock is not adjustable (no CAP_SYS_TIME) -- running in read-only mode");
    }

    loop {
        tokio::select! {
            Ok(()) = offset_rx.changed() => {
                let Some(SelectedOffset { offset, ledger_sequence, leap }) = *offset_rx.borrow() else {
                    continue;
                };
                if clock.is_adjustable() {
                    let unix_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs() as i64);
                    apply_leap(clock.as_ref(), leap, &mut armed_leap, unix_secs);
                }
                // The selection loop reconciles its cache against the step
                // ledger *it* saw. If we have stepped since, this offset still
                // contains that step and applying it would double it; skip it
                // and wait for the next, reconciled, selection.
                let current_sequence = step_tx.borrow().sequence();
                if ledger_sequence != current_sequence {
                    debug!(
                        "Ignoring offset {} computed against step ledger #{} (now #{})",
                        offset, ledger_sequence, current_sequence
                    );
                    continue;
                }
                let offset_ns = offset.to_nanos() as f64;
                let now = Instant::now();
                let interval_secs = last_sample
                    .map_or(0.0, |prev| now.saturating_duration_since(prev).as_secs_f64());
                last_sample = Some(now);
                let action = servo.sample(offset_ns, interval_secs);

                // Record clock offset and frequency metrics.
                if metrics_enabled {
                    instruments::record_clock_offset(offset.to_seconds_f64());
                    instruments::record_clock_frequency(servo.frequency());
                }

                match action {
                    ServoAction::AdjustFrequency { ppm } => {
                        if clock.is_adjustable() {
                            if let Err(e) = clock.adjust_frequency(ppm) {
                                warn!("Failed to adjust frequency: {}", e);
                            }
                            debug!(
                                "Clock frequency adjusted: {:.3} PPM, offset: {}",
                                ppm, offset
                            );
                        } else {
                            debug!(
                                "Clock offset: {} (read-only mode, would adjust {:.3} PPM)",
                                offset, ppm
                            );
                        }
                    }
                    ServoAction::Step { offset_ns } => {
                        let step = NtpDuration::from_nanos(offset_ns);
                        if clock.is_adjustable() {
                            let before = Instant::now();
                            match clock.step(step) {
                                Ok(()) => {
                                    let after = Instant::now();
                                    // Publish the step before logging so the
                                    // selection loop sees it as early as possible.
                                    step_tx.send_modify(|ledger| ledger.record(before, after, step));
                                    info!("Clock stepped by {}", step);
                                    // The servo kept its frequency estimate but
                                    // dropped the pre-step phase term; hand the
                                    // kernel just the estimate.
                                    if let Err(e) = clock.adjust_frequency(servo.frequency()) {
                                        warn!("Failed to adjust frequency after step: {}", e);
                                    }
                                }
                                Err(e) => warn!("Failed to step clock: {}", e),
                            }
                        } else {
                            info!(
                                "Clock offset: {} (read-only mode, would step by {})",
                                offset, step
                            );
                        }
                    }
                    ServoAction::Reject { offset_ns } => {
                        let rejects = servo.consecutive_rejects();
                        warn!(
                            "Refused implausible offset {} ns (panic threshold exceeded); \
                             clock NOT stepped. Check upstream time sources for spoofing, \
                             corruption, or NTP-era handling bugs.",
                            offset_ns
                        );
                        if panic_restart_after > 0 && rejects >= panic_restart_after {
                            error!(
                                "Clock is stranded: {} consecutive offsets exceeded the panic \
                                 threshold (last {} ns). Exiting so the supervisor can restart \
                                 the daemon with allow_initial_step armed \
                                 (clock.panic_restart_after={}).",
                                rejects, offset_ns, panic_restart_after
                            );
                            return DisciplineExit::PanicStranded {
                                rejects,
                                last_offset_ns: offset_ns,
                            };
                        }
                    }
                    ServoAction::None => {
                        debug!(
                            "Servo warming up ({} samples), offset: {}",
                            servo.sample_count(),
                            offset
                        );
                    }
                }
            }
            Ok(()) = shutdown.changed() => {
                info!("Clock discipline shutting down");
                return DisciplineExit::Shutdown;
            }
        }
    }
}

/// Arm or disarm the kernel leap second to match `leap`.
///
/// NTP's leap indicator warns about a leap at the end of the current
/// *month*, while the kernel inserts/deletes at the end of the current
/// *day*, so the kernel is only armed on the last day of the month (UTC).
fn apply_leap(clock: &dyn Clock, leap: LeapIndicator, armed: &mut LeapIndicator, unix_secs: i64) {
    let wanted = if is_last_day_of_month_utc(unix_secs) {
        leap
    } else {
        LeapIndicator::NoWarning
    };
    if wanted == *armed {
        return;
    }
    match clock.set_leap(wanted) {
        Ok(()) => {
            match wanted {
                LeapIndicator::LastMinute61Seconds => {
                    info!("Leap second insertion armed for the end of today (UTC)")
                }
                LeapIndicator::LastMinute59Seconds => {
                    info!("Leap second deletion armed for the end of today (UTC)")
                }
                _ => info!("Kernel leap second disarmed"),
            }
            *armed = wanted;
        }
        Err(e) => {
            warn!("Failed to set kernel leap status: {}", e);
            // Don't retry on every sample for an unsupported clock.
            *armed = wanted;
        }
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn is_last_day_of_month_utc(unix_secs: i64) -> bool {
    let day = unix_secs.div_euclid(86_400);
    civil_from_days(day).1 != civil_from_days(day + 1).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtime_clock::mock::MockClock;
    use rtime_core::timestamp::NtpTimestamp;
    use std::time::Duration;
    use tokio::task::JoinHandle;

    struct Harness {
        clock: MockClock,
        offset_tx: watch::Sender<Option<SelectedOffset>>,
        step_rx: watch::Receiver<StepLedger>,
        shutdown_tx: watch::Sender<bool>,
        task: JoinHandle<DisciplineExit>,
    }

    fn start(config: ServoConfig, panic_restart_after: u32, adjustable: bool) -> Harness {
        let clock = MockClock::new(NtpTimestamp::new(3_900_000_000, 0));
        clock.set_adjustable(adjustable);
        let (offset_tx, offset_rx) = watch::channel(None);
        let (step_tx, step_rx) = watch::channel(StepLedger::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_clock_discipline(
            Arc::new(clock.clone()),
            offset_rx,
            step_tx,
            config,
            panic_restart_after,
            shutdown_rx,
            false,
        ));
        Harness {
            clock,
            offset_tx,
            step_rx,
            shutdown_tx,
            task,
        }
    }

    impl Harness {
        /// Publish an offset (against the current ledger) and give the task
        /// time to consume it (the watch channel keeps only the latest).
        async fn publish_ms(&self, ms: i64) {
            let seq = self.step_rx.borrow().sequence();
            self.publish_with_seq(ms, seq).await;
        }

        async fn publish_with_seq(&self, ms: i64, ledger_sequence: u64) {
            self.offset_tx
                .send(Some(SelectedOffset {
                    offset: NtpDuration::from_millis(ms),
                    ledger_sequence,
                    leap: LeapIndicator::NoWarning,
                }))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        async fn stop(self) -> DisciplineExit {
            let _ = self.shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(2), self.task)
                .await
                .expect("discipline task did not stop")
                .unwrap()
        }
    }

    fn config() -> ServoConfig {
        ServoConfig {
            step_threshold_ns: 128e6,
            panic_threshold_ns: 1e12,
            allow_initial_step: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn large_offset_steps_and_is_recorded_in_ledger() {
        let h = start(config(), 0, true);
        h.publish_ms(500).await;
        assert_eq!(h.clock.steps(), vec![NtpDuration::from_millis(500)]);
        assert_eq!(h.step_rx.borrow().sequence(), 1);
        assert!(matches!(h.stop().await, DisciplineExit::Shutdown));
    }

    #[tokio::test]
    async fn offset_from_a_stale_ledger_is_not_reapplied() {
        let h = start(config(), 0, true);
        h.publish_ms(500).await;
        assert_eq!(h.clock.steps().len(), 1);
        // Computed before the step was known (ledger #0): must be ignored or
        // the step would be applied twice.
        h.publish_with_seq(500, 0).await;
        assert_eq!(h.clock.steps().len(), 1);
        h.stop().await;
    }

    #[tokio::test]
    async fn small_offsets_slew_the_frequency() {
        let h = start(config(), 0, true);
        for _ in 0..12 {
            h.publish_ms(5).await;
        }
        assert!(h.clock.steps().is_empty());
        assert!(
            h.clock.get_frequency() > 0.0,
            "clock behind: frequency must be raised, got {}",
            h.clock.get_frequency()
        );
        h.stop().await;
    }

    #[tokio::test]
    async fn read_only_clock_is_never_touched() {
        let h = start(config(), 0, false);
        h.publish_ms(500).await;
        for _ in 0..8 {
            h.publish_ms(5).await;
        }
        assert!(h.clock.steps().is_empty());
        assert_eq!(h.clock.get_frequency(), 0.0);
        assert_eq!(h.step_rx.borrow().sequence(), 0);
        h.stop().await;
    }

    #[tokio::test]
    async fn stranded_clock_exits_after_consecutive_panic_rejects() {
        let cfg = ServoConfig {
            panic_threshold_ns: 1e9,
            allow_initial_step: false,
            ..config()
        };
        let h = start(cfg, 3, true);
        for _ in 0..3 {
            h.publish_ms(10_000).await;
        }
        let exit = tokio::time::timeout(Duration::from_secs(2), h.task)
            .await
            .expect("task should exit by itself")
            .unwrap();
        match exit {
            DisciplineExit::PanicStranded {
                rejects,
                last_offset_ns,
            } => {
                assert_eq!(rejects, 3);
                assert_eq!(last_offset_ns, 10_000_000_000);
            }
            DisciplineExit::Shutdown => panic!("expected PanicStranded"),
        }
        assert!(h.clock.steps().is_empty());
    }

    #[test]
    fn leap_is_armed_only_on_the_last_day_of_the_month() {
        let clock = MockClock::new(NtpTimestamp::ZERO);
        let mut armed = LeapIndicator::NoWarning;
        let dec31_2016 = 17_166 * 86_400 + 3600;

        // Announced earlier in the month: not armed yet.
        apply_leap(
            &clock,
            LeapIndicator::LastMinute61Seconds,
            &mut armed,
            dec31_2016 - 86_400 * 10,
        );
        assert_eq!(clock.leap(), LeapIndicator::NoWarning);

        apply_leap(
            &clock,
            LeapIndicator::LastMinute61Seconds,
            &mut armed,
            dec31_2016,
        );
        assert_eq!(clock.leap(), LeapIndicator::LastMinute61Seconds);
        assert_eq!(armed, LeapIndicator::LastMinute61Seconds);

        // Upstreams withdraw the warning: disarmed.
        apply_leap(&clock, LeapIndicator::NoWarning, &mut armed, dec31_2016);
        assert_eq!(clock.leap(), LeapIndicator::NoWarning);
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2016-12-31 (a real leap-second day) is day 17166.
        assert_eq!(civil_from_days(17_166), (2016, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn last_day_of_month() {
        let dec31_2016 = 17_166 * 86_400 + 3600;
        assert!(is_last_day_of_month_utc(dec31_2016));
        assert!(!is_last_day_of_month_utc(dec31_2016 - 86_400));
        // Leap-year February.
        assert!(is_last_day_of_month_utc(11_016 * 86_400));
        assert!(!is_last_day_of_month_utc(11_015 * 86_400));
    }
}
