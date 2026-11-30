use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::sync::{RwLock, mpsc, watch};
use tracing::{debug, error, info, warn};

use rtime_clock::unix::UnixClock;
use rtime_core::clock::{Clock, LeapIndicator};
use rtime_core::config::RtimeConfig;
use rtime_core::selection::select_sources;
use rtime_core::servo::ServoConfig;
use rtime_core::source::{SourceId, SourceMeasurement};
use rtime_core::steps::StepLedger;
use rtime_core::timestamp::{NtpDuration, NtpTimestamp};
use rtime_metrics::instruments;
use rtime_ntp::server::ServerState;

use crate::clock_discipline::{self, DisciplineExit};
use crate::management::{self, DaemonStatus, SourceStatus};
use crate::measurement::{SelectedOffset, StampedMeasurement};
use crate::ntp_client;
use crate::ntp_server;
use crate::ptp_node;

/// Channel buffer size for source measurements.
const MEASUREMENT_CHANNEL_SIZE: usize = 64;

/// The daemon orchestrator. Spawns and manages NTP client tasks, the NTP server,
/// the source selection loop, and the clock discipline task.
pub struct Daemon {
    config: Arc<RtimeConfig>,
    measurement_tx: Option<mpsc::Sender<StampedMeasurement>>,
    measurement_rx: mpsc::Receiver<StampedMeasurement>,
    offset_tx: watch::Sender<Option<SelectedOffset>>,
    offset_rx: watch::Receiver<Option<SelectedOffset>>,
    /// Ledger of clock steps applied by the discipline task, consulted by the
    /// selection loop to reconcile measurements taken before a step.
    step_tx: watch::Sender<StepLedger>,
    step_rx: watch::Receiver<StepLedger>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    daemon_status: Arc<RwLock<DaemonStatus>>,
    /// Shared readiness flag: set to true after the first successful source selection.
    ready: Arc<AtomicBool>,
}

impl Daemon {
    pub fn new(config: RtimeConfig) -> Self {
        let (measurement_tx, measurement_rx) = mpsc::channel(MEASUREMENT_CHANNEL_SIZE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (offset_tx, offset_rx) = watch::channel(None);
        let (step_tx, step_rx) = watch::channel(StepLedger::new());

        Self {
            config: Arc::new(config),
            measurement_tx: Some(measurement_tx),
            measurement_rx,
            offset_tx,
            offset_rx,
            step_tx,
            step_rx,
            shutdown_tx,
            shutdown_rx,
            daemon_status: Arc::new(RwLock::new(DaemonStatus::new())),
            ready: Arc::new(AtomicBool::new(false)),
        }
    }

    /// A handle that requests a graceful shutdown when `true` is sent
    /// (used by the signal handler in `main`).
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Run the daemon. This is the main entry point that spawns all tasks
    /// and waits for shutdown.
    pub async fn run(&mut self) -> Result<()> {
        info!("rTime daemon starting");

        let start_time = tokio::time::Instant::now();

        // Spawn metrics exporter if enabled.
        let metrics_handle = if self.config.metrics.enabled {
            let metrics_addr: SocketAddr = self.config.metrics.listen.parse().context(format!(
                "invalid metrics listen address: {}",
                self.config.metrics.listen
            ))?;

            let exporter = rtime_metrics::exporter::MetricsExporter::new(Arc::clone(&self.ready));

            let handle = tokio::spawn(async move {
                if let Err(e) = exporter.serve(metrics_addr).await {
                    error!("Metrics server exited with error: {}", e);
                }
            });

            info!("Metrics exporter enabled on {}", self.config.metrics.listen);
            Some(handle)
        } else {
            info!("Metrics exporter disabled");
            None
        };

        // Spawn uptime recording task if metrics are enabled.
        let uptime_handle = if self.config.metrics.enabled {
            let shutdown = self.shutdown_rx.clone();
            let handle = tokio::spawn(async move {
                let mut shutdown = shutdown;
                let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(15));
                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            instruments::record_uptime(start_time.elapsed().as_secs_f64());
                        }
                        result = shutdown.changed() => {
                            if result.is_ok() && *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            });
            Some(handle)
        } else {
            None
        };

        // Spawn management API if enabled. Bind failures are NOT fatal —
        // NTP is the core service; an auxiliary API should not take it down.
        // See rTime issue #45 — previously this used `?` and a bind-port
        // race caused an infinite process-restart loop via `daemon -R 5`.
        let management_handle = if self.config.management.enabled {
            let mgmt_addr: SocketAddr = self.config.management.listen.parse().context(format!(
                "invalid management listen address: {}",
                self.config.management.listen
            ))?;

            match bind_tcp_reuseaddr(mgmt_addr) {
                Ok(listener) => {
                    let status = Arc::clone(&self.daemon_status);
                    let api_key = self.config.management.api_key.clone();
                    let router = management::management_router(status, api_key);

                    let handle = tokio::spawn(async move {
                        if let Err(e) = axum::serve(listener, router).await {
                            error!("Management API exited with error: {}", e);
                        }
                    });

                    info!(
                        "Management API enabled on {}",
                        self.config.management.listen
                    );
                    Some(handle)
                }
                Err(e) => {
                    warn!(
                        "Management API bind failed on {} ({}); continuing without it",
                        mgmt_addr, e
                    );
                    None
                }
            }
        } else {
            info!("Management API disabled");
            None
        };

        // Shared server state, updated by the selection task.
        let server_state = Arc::new(RwLock::new(ServerState::default()));

        // Spawn NTP client tasks for each configured source.
        let mut client_handles = Vec::new();
        for source in &self.config.ntp.sources {
            // Name resolution happens inside the client task (async, with
            // retry and periodic re-resolution) so one unresolvable source at
            // boot cannot take the whole daemon down.
            info!("Spawning NTP client for source: {}", source.address);
            let address = source.address.clone();

            let tx = self
                .measurement_tx
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "measurement_tx already taken before spawning NTP client for {}",
                        source.address
                    )
                })?
                .clone();
            let shutdown = self.shutdown_rx.clone();
            let step_rx = self.step_rx.clone();
            let metrics_enabled = self.config.metrics.enabled;
            let min_poll = source.min_poll;
            let max_poll = source.max_poll;

            let handle = tokio::spawn(async move {
                if let Err(e) = ntp_client::run_ntp_client(
                    address.clone(),
                    tx,
                    step_rx,
                    shutdown,
                    metrics_enabled,
                    min_poll,
                    max_poll,
                )
                .await
                {
                    error!("NTP client for {} exited with error: {}", address, e);
                }
            });

            client_handles.push(handle);
        }

        // Spawn PTP client node task if enabled.
        let ptp_handle = if self.config.ptp.enabled {
            let ptp_config = Arc::new(self.config.ptp.clone());
            let tx = self
                .measurement_tx
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!("measurement_tx already taken before spawning PTP node")
                })?
                .clone();
            let shutdown = self.shutdown_rx.clone();

            let handle = tokio::spawn(async move {
                if let Err(e) = ptp_node::run_ptp_node(ptp_config, tx, shutdown).await {
                    error!("PTP node exited with error: {}", e);
                }
            });

            info!(
                "PTP node enabled (domain={}, interface={})",
                self.config.ptp.domain, self.config.ptp.interface
            );
            Some(handle)
        } else {
            info!("PTP node disabled");
            None
        };

        if client_handles.is_empty() && !self.config.ptp.enabled {
            warn!("No NTP sources or PTP configured -- daemon will not synchronize");
        }

        // Spawn NTP server task if enabled.
        let server_handle = if self.config.ntp.enabled {
            let listen_addr: SocketAddr = self.config.ntp.listen.parse().context(format!(
                "invalid NTP listen address: {}",
                self.config.ntp.listen
            ))?;

            let state = Arc::clone(&server_state);
            let mut shutdown = self.shutdown_rx.clone();
            let metrics_enabled = self.config.metrics.enabled;

            let rate_limit = self.config.ntp.rate_limit;
            let rate_burst = self.config.ntp.rate_burst;

            // Bind failures (address not yet assigned at boot, port held by
            // another daemon) are retried with backoff instead of leaving the
            // daemon running without its server.
            let handle = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    let result = ntp_server::run_ntp_server(
                        listen_addr,
                        Arc::clone(&state),
                        shutdown.clone(),
                        metrics_enabled,
                        rate_limit,
                        rate_burst,
                    )
                    .await;
                    if *shutdown.borrow() {
                        break;
                    }
                    match result {
                        Ok(()) => break,
                        Err(e) => {
                            error!(
                                "NTP server failed: {:#}; retrying in {}s",
                                e,
                                backoff.as_secs()
                            );
                            tokio::select! {
                                _ = tokio::time::sleep(backoff) => {}
                                _ = shutdown.changed() => {}
                            }
                            if *shutdown.borrow() {
                                break;
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(60));
                        }
                    }
                }
            });

            info!("NTP server enabled on {}", self.config.ntp.listen);
            Some(handle)
        } else {
            info!("NTP server disabled");
            None
        };

        // Spawn clock discipline task if enabled. If it reports the clock as
        // stranded (panic clamp tripping repeatedly), it requests shutdown and
        // `run` returns an error so the supervisor restarts us with the
        // `allow_initial_step` bypass armed.
        let fatal: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let discipline_handle = if self.config.clock.discipline {
            let clock: Arc<dyn Clock> = Arc::new(UnixClock::new());
            let offset_rx = self.offset_rx.clone();
            let step_tx = self.step_tx.clone();
            let shutdown = self.shutdown_rx.clone();
            let shutdown_tx = self.shutdown_tx.clone();
            let metrics_enabled = self.config.metrics.enabled;
            let panic_restart_after = self.config.clock.panic_restart_after;
            let fatal = Arc::clone(&fatal);

            let servo_config = ServoConfig {
                step_threshold_ns: self.config.clock.step_threshold_ms * 1_000_000.0,
                panic_threshold_ns: self.config.clock.panic_threshold_ms * 1_000_000.0,
                allow_initial_step: self.config.clock.allow_initial_step,
                ..Default::default()
            };

            info!(
                "Clock discipline enabled (adjustable={}, step_threshold={:.0}ms, panic_threshold={:.0}ms, allow_initial_step={}, panic_restart_after={})",
                clock.is_adjustable(),
                self.config.clock.step_threshold_ms,
                self.config.clock.panic_threshold_ms,
                self.config.clock.allow_initial_step,
                panic_restart_after,
            );

            let handle = tokio::spawn(async move {
                let exit = clock_discipline::run_clock_discipline(
                    clock,
                    offset_rx,
                    step_tx,
                    servo_config,
                    panic_restart_after,
                    shutdown,
                    metrics_enabled,
                )
                .await;
                if let DisciplineExit::PanicStranded {
                    rejects,
                    last_offset_ns,
                } = exit
                {
                    if let Ok(mut slot) = fatal.lock() {
                        *slot = Some(format!(
                            "clock stranded: {} consecutive offsets exceeded the panic \
                             threshold (last {} ns); restarting for allow_initial_step",
                            rejects, last_offset_ns
                        ));
                    }
                    let _ = shutdown_tx.send(true);
                }
            });

            Some(handle)
        } else {
            info!("Clock discipline disabled (--no-discipline)");
            None
        };

        // Drop our sender so the selection loop can detect
        // when all client tasks have exited (channel closes).
        drop(self.measurement_tx.take());

        // Run the selection loop in the current task while supervising the
        // core tasks: if the clock discipline or the NTP server task dies
        // unexpectedly (panic), stop the daemon with an error so the service
        // supervisor restarts it instead of running half-broken.
        let metrics_enabled = self.config.metrics.enabled;
        let daemon_status = Arc::clone(&self.daemon_status);
        let ready = Arc::clone(&self.ready);
        let mut discipline_handle = discipline_handle;
        let mut server_handle = server_handle;
        {
            let selection = self.run_selection_loop(
                Arc::clone(&server_state),
                metrics_enabled,
                daemon_status,
                ready,
            );
            tokio::pin!(selection);
            tokio::select! {
                _ = &mut selection => {}
                res = join_optional(&mut discipline_handle) => {
                    discipline_handle = None;
                    if let Err(e) = res {
                        set_fatal(&fatal, format!("clock discipline task died: {e}"));
                    }
                }
                res = join_optional(&mut server_handle) => {
                    server_handle = None;
                    if let Err(e) = res {
                        set_fatal(&fatal, format!("NTP server task died: {e}"));
                    }
                }
            }
        }

        // Signal shutdown to all tasks.
        let _ = self.shutdown_tx.send(true);

        // Wait for all client tasks to finish.
        for handle in client_handles {
            let _ = handle.await;
        }

        // Wait for server task to finish.
        if let Some(handle) = server_handle {
            let _ = handle.await;
        }

        // Wait for PTP node task to finish.
        if let Some(handle) = ptp_handle {
            let _ = handle.await;
        }

        // Wait for discipline task to finish.
        if let Some(handle) = discipline_handle {
            let _ = handle.await;
        }

        // Wait for metrics tasks to finish.
        if let Some(handle) = metrics_handle {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = uptime_handle {
            let _ = handle.await;
        }

        // Wait for management API to finish.
        if let Some(handle) = management_handle {
            handle.abort();
            let _ = handle.await;
        }

        let fatal_reason = fatal.lock().ok().and_then(|slot| slot.clone());
        if let Some(reason) = fatal_reason {
            error!("rTime daemon stopping with error: {}", reason);
            bail!(reason);
        }

        info!("rTime daemon stopped");
        Ok(())
    }

    /// The selection loop receives measurements from the source tasks, runs
    /// Marzullo's algorithm / source selection, and updates the server state.
    /// When a system offset is computed, it is sent to the clock discipline
    /// task.
    ///
    /// A periodic tick re-evaluates the cache even when no measurement
    /// arrives, so the daemon stops advertising itself as synchronized once
    /// its sources are gone (holdover).
    /// Run the selection loop (see [`selection_loop`]) with this daemon's
    /// channels and configuration.
    async fn run_selection_loop(
        &mut self,
        server_state: Arc<RwLock<ServerState>>,
        metrics_enabled: bool,
        daemon_status: Arc<RwLock<DaemonStatus>>,
        ready: Arc<AtomicBool>,
    ) {
        let params = SelectionParams {
            min_sources: self.config.clock.min_sources,
            configured_sources: self.config.ntp.sources.len()
                + usize::from(self.config.ptp.enabled),
            initial_sync_wait: Duration::from_secs(self.config.clock.initial_sync_wait_secs),
            tick: SELECTION_TICK,
            no_peer_holdover: NO_PEER_HOLDOVER,
            metrics_enabled,
        };
        selection_loop(
            params,
            &mut self.measurement_rx,
            self.step_rx.clone(),
            &self.offset_tx,
            self.shutdown_rx.clone(),
            server_state,
            daemon_status,
            ready,
        )
        .await;
    }
}

/// Tunables of the selection loop (constants in production, short in tests).
struct SelectionParams {
    min_sources: u32,
    configured_sources: usize,
    initial_sync_wait: Duration,
    tick: Duration,
    no_peer_holdover: Duration,
    metrics_enabled: bool,
}

/// The selection loop receives measurements from the source tasks, runs
/// Marzullo's algorithm / source selection, and updates the server state.
/// When a system offset is computed, it is sent to the clock discipline
/// task.
///
/// A periodic tick re-evaluates the cache even when no measurement
/// arrives, so the daemon stops advertising itself as synchronized once
/// its sources are gone (holdover).
#[allow(clippy::too_many_arguments)]
async fn selection_loop(
    params: SelectionParams,
    measurement_rx: &mut mpsc::Receiver<StampedMeasurement>,
    step_rx: watch::Receiver<StepLedger>,
    offset_tx: &watch::Sender<Option<SelectedOffset>>,
    mut shutdown: watch::Receiver<bool>,
    server_state: Arc<RwLock<ServerState>>,
    daemon_status: Arc<RwLock<DaemonStatus>>,
    ready: Arc<AtomicBool>,
) {
    let mut sel = SelectionState::new(
        params.min_sources,
        params.configured_sources,
        params.initial_sync_wait,
    );
    sel.no_peer_holdover = params.no_peer_holdover;
    let metrics_enabled = params.metrics_enabled;

    let mut tick = tokio::time::interval(params.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let publish = tokio::select! {
            Some(stamped) = measurement_rx.recv() => {
                let m = &stamped.measurement;
                debug!(
                    "Measurement from {}: offset={:+.3}ms delay={:.3}ms jitter={:.3}ms stratum={}",
                    m.id,
                    m.offset.to_millis_f64(),
                    m.delay.to_millis_f64(),
                    m.jitter * 1000.0,
                    m.stratum,
                );
                sel.first_measurement_at.get_or_insert_with(Instant::now);
                sel.cache.insert(m.id.to_string(), stamped);
                true
            }
            _ = tick.tick() => false,
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    info!("Selection loop shutting down");
                    break;
                }
                continue;
            }
        };

        // Reconcile every cached measurement with the clock steps applied
        // since it was taken, dropping expired / straddling ones.
        let (measurements, ledger_sequence) = {
            let ledger = step_rx.borrow();
            (
                usable_measurements(&mut sel.cache, &ledger, Instant::now()),
                ledger.sequence(),
            )
        };
        let result = select_sources(&measurements);
        let peer = result
            .system_peer
            .as_ref()
            .and_then(|id| measurements.iter().find(|m| m.id == *id));

        if metrics_enabled && publish {
            instruments::record_selection_truechimers(result.truechimers.len());
            instruments::record_selection_falsetickers(result.falsetickers.len());
            instruments::record_clock_jitter(result.system_jitter);
        }

        let now = Instant::now();
        match peer {
            Some(selected) => {
                sel.last_peer_at = Some(now);
                if publish {
                    debug!(
                        "Selection: system_offset={:+.3}ms truechimers={} falsetickers={} jitter={:.3}ms",
                        result.system_offset.to_millis_f64(),
                        result.truechimers.len(),
                        result.falsetickers.len(),
                        result.system_jitter * 1000.0,
                    );
                    if sel.initial_sync_allowed(result.truechimers.len(), now) {
                        let leap = vote_leap(&measurements, &result.truechimers);
                        let new_state = synced_server_state(selected, result.system_jitter, leap);
                        let changed = {
                            let mut state = server_state.write().await;
                            let changed = state.stratum != new_state.stratum
                                || state.reference_id != new_state.reference_id
                                || state.leap_indicator != new_state.leap_indicator;
                            *state = new_state;
                            changed
                        };
                        if changed || sel.current_peer.as_ref() != Some(&selected.id) {
                            info!(
                                "Synchronized to {} (stratum {}, offset {:+.3}ms, {} truechimers)",
                                selected.id,
                                new_state.stratum,
                                result.system_offset.to_millis_f64(),
                                result.truechimers.len(),
                            );
                        }
                        sel.current_peer = Some(selected.id.clone());
                        sel.published = true;
                        if metrics_enabled {
                            instruments::record_clock_stratum(new_state.stratum);
                            instruments::record_clock_offset(result.system_offset.to_seconds_f64());
                        }

                        let _ = offset_tx.send(Some(SelectedOffset {
                            offset: result.system_offset,
                            ledger_sequence,
                            leap,
                        }));

                        if !ready.swap(true, Ordering::Relaxed) {
                            info!("Daemon ready: source selection complete");
                        }
                    } else {
                        info!(
                            "Waiting for {} agreeing sources before the first clock \
                             correction ({} so far)",
                            sel.required_sources(),
                            result.truechimers.len(),
                        );
                    }
                }
            }
            None => {
                if publish && !measurements.is_empty() {
                    warn!(
                        "No system peer selected ({} measurements, {} truechimers, {} rejected)",
                        measurements.len(),
                        result.truechimers.len(),
                        result.falsetickers.len(),
                    );
                }
                if sel.current_peer.is_some() && sel.holdover_expired(measurements.is_empty(), now)
                {
                    warn!(
                        "Lost all usable time sources; advertising unsynchronized \
                         (stratum 16) to clients"
                    );
                    *server_state.write().await = ServerState::default();
                    sel.current_peer = None;
                    ready.store(false, Ordering::Relaxed);
                    if metrics_enabled {
                        instruments::record_clock_stratum(16);
                    }
                }
            }
        }

        // Update management API status.
        {
            let state = *server_state.read().await;
            let mut mgmt = daemon_status.write().await;
            mgmt.clock.offset_ms = result.system_offset.to_millis_f64();
            mgmt.clock.jitter_ms = result.system_jitter * 1000.0;
            mgmt.clock.stratum = state.stratum;
            mgmt.clock.synchronized = sel.current_peer.is_some();
            mgmt.sources = measurements
                .iter()
                .map(|m| SourceStatus {
                    id: m.id.to_string(),
                    offset_ms: m.offset.to_millis_f64(),
                    delay_ms: m.delay.to_millis_f64(),
                    jitter_ms: m.jitter * 1000.0,
                    stratum: m.stratum,
                    reachable: result.truechimers.contains(&m.id),
                    selected: result.system_peer.as_ref() == Some(&m.id),
                })
                .collect();
        }
    }
}

/// Await an optional task handle; pending forever when there is none.
async fn join_optional(
    handle: &mut Option<tokio::task::JoinHandle<()>>,
) -> Result<(), tokio::task::JoinError> {
    match handle.as_mut() {
        Some(h) => h.await,
        None => std::future::pending().await,
    }
}

/// Record a fatal error (first one wins) so `run` returns it.
fn set_fatal(fatal: &std::sync::Mutex<Option<String>>, reason: String) {
    error!("{}", reason);
    if let Ok(mut slot) = fatal.lock() {
        slot.get_or_insert(reason);
    }
}

/// How often the selection loop re-evaluates its cache without a new
/// measurement (expiry, holdover).
const SELECTION_TICK: Duration = Duration::from_secs(16);

/// How long the daemon keeps advertising its last synchronized state while
/// sources are cached but no system peer can be selected. When the cache
/// empties (every source silent past its validity window) it unsynchronizes
/// immediately.
const NO_PEER_HOLDOVER: Duration = Duration::from_secs(15 * 60);

/// Mutable state of the selection loop.
struct SelectionState {
    cache: HashMap<String, StampedMeasurement>,
    min_sources: usize,
    initial_sync_wait: Duration,
    first_measurement_at: Option<Instant>,
    /// Whether an offset has ever been published to the discipline task.
    published: bool,
    /// Current system peer while we advertise ourselves as synchronized.
    current_peer: Option<SourceId>,
    last_peer_at: Option<Instant>,
    /// See [`NO_PEER_HOLDOVER`].
    no_peer_holdover: Duration,
}

impl SelectionState {
    fn new(min_sources: u32, configured_sources: usize, initial_sync_wait: Duration) -> Self {
        let min_sources = (min_sources as usize).min(configured_sources).max(1);
        Self {
            cache: HashMap::new(),
            min_sources,
            initial_sync_wait,
            first_measurement_at: None,
            published: false,
            current_peer: None,
            last_peer_at: None,
            no_peer_holdover: NO_PEER_HOLDOVER,
        }
    }

    fn required_sources(&self) -> usize {
        self.min_sources
    }

    /// The first correction (which may be an unbounded initial step) needs
    /// `min_sources` agreeing truechimers, or the initial wait to have passed.
    /// Later corrections are bounded by the servo's panic threshold and are
    /// not gated.
    fn initial_sync_allowed(&self, truechimers: usize, now: Instant) -> bool {
        if self.published || truechimers >= self.min_sources {
            return true;
        }
        let waited = self
            .first_measurement_at
            .is_some_and(|t| now.saturating_duration_since(t) >= self.initial_sync_wait);
        if waited {
            warn!(
                "Only {} of {} required sources agree after {}s; proceeding with the first \
                 clock correction anyway",
                truechimers,
                self.min_sources,
                self.initial_sync_wait.as_secs()
            );
        }
        waited
    }

    fn holdover_expired(&self, cache_empty: bool, now: Instant) -> bool {
        cache_empty
            || self
                .last_peer_at
                .is_none_or(|t| now.saturating_duration_since(t) >= self.no_peer_holdover)
    }
}

/// The leap warning a strict majority of the truechimers agree on, else
/// `NoWarning`: one confused (or hostile) upstream cannot schedule a leap
/// second for us and our clients.
fn vote_leap(measurements: &[SourceMeasurement], truechimers: &[SourceId]) -> LeapIndicator {
    let votes: Vec<LeapIndicator> = measurements
        .iter()
        .filter(|m| truechimers.contains(&m.id))
        .map(|m| m.leap_indicator)
        .collect();
    let majority = votes.len() / 2 + 1;
    [
        LeapIndicator::LastMinute61Seconds,
        LeapIndicator::LastMinute59Seconds,
    ]
    .into_iter()
    .find(|leap| votes.iter().filter(|v| *v == leap).count() >= majority)
    .unwrap_or(LeapIndicator::NoWarning)
}

/// Server state advertised while synchronized to `selected`.
fn synced_server_state(
    selected: &SourceMeasurement,
    system_jitter: f64,
    leap: LeapIndicator,
) -> ServerState {
    // RFC 5905 §7.3: above stratum 1 the reference ID identifies the
    // upstream server (its IPv4 address), which lets downstream servers
    // detect timing loops. IPv6 upstreams would need an MD5 hash of the
    // address; we pass the upstream's own reference ID through instead.
    let reference_id = match &selected.id {
        SourceId::Ntp {
            address,
            reference_id,
        } => match address.ip() {
            std::net::IpAddr::V4(v4) => u32::from(v4),
            std::net::IpAddr::V6(_) => *reference_id,
        },
        SourceId::Ptp { .. } => u32::from_be_bytes(*b"PTP\0"),
        SourceId::RefClock { .. } => u32::from_be_bytes(*b"REF\0"),
    };
    ServerState {
        stratum: selected.stratum.saturating_add(1).min(16),
        reference_id,
        reference_ts: NtpTimestamp::now(),
        root_delay: selected
            .root_delay
            .to_ntp_short()
            .saturating_add(selected.delay.abs().to_ntp_short()),
        root_dispersion: selected
            .root_dispersion
            .to_ntp_short()
            .saturating_add(selected.dispersion.abs().to_ntp_short())
            .saturating_add(NtpDuration::from_seconds_f64(system_jitter.max(0.0)).to_ntp_short()),
        leap_indicator: leap,
        precision: ServerState::default().precision,
    }
}

/// Reconcile the cached per-source measurements with the clock steps applied
/// since each was taken, dropping the ones that can no longer be trusted.
///
/// - Expired entries (source silent for longer than its validity window) are
///   evicted so a dead source cannot keep voting with stale data.
/// - Entries whose exchange straddled a step, or that predate the ledger
///   horizon, are evicted: their offsets mix pre- and post-step timestamps.
/// - Entries taken before a step have the step removed from their offset, so a
///   correction is never re-applied from a stale cache (the doubling failure
///   this guards against is described in [`rtime_core::steps`]).
fn usable_measurements(
    cache: &mut HashMap<String, StampedMeasurement>,
    ledger: &StepLedger,
    now: Instant,
) -> Vec<SourceMeasurement> {
    let mut usable = Vec::with_capacity(cache.len());
    cache.retain(|key, stamped| {
        if stamped.is_expired(now) {
            debug!("Dropping expired measurement from {}", key);
            return false;
        }
        match ledger.correct(
            stamped.started_at,
            stamped.finished_at,
            stamped.measurement.offset,
        ) {
            Some(offset) => {
                let mut m = stamped.measurement.clone();
                if offset != m.offset {
                    debug!(
                        "Measurement from {} predates a clock step; offset {} -> {}",
                        key, m.offset, offset
                    );
                    m.offset = offset;
                }
                usable.push(m);
                true
            }
            None => {
                debug!(
                    "Dropping measurement from {}: its exchange overlapped a clock step",
                    key
                );
                false
            }
        }
    });
    usable
}

/// Bind a TCP listener with `SO_REUSEADDR` so a restarted process can reclaim
/// its port immediately instead of racing against TIME_WAIT sockets from the
/// prior instance. See rTime issue #45.
fn bind_tcp_reuseaddr(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    // ── selection loop, driven through its real channels ────────────────

    struct Loop {
        tx: mpsc::Sender<StampedMeasurement>,
        offset_rx: watch::Receiver<Option<SelectedOffset>>,
        step_tx: watch::Sender<StepLedger>,
        shutdown_tx: watch::Sender<bool>,
        state: Arc<RwLock<ServerState>>,
        status: Arc<RwLock<DaemonStatus>>,
        ready: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    fn spawn_loop(
        min_sources: u32,
        configured: usize,
        initial_wait_ms: u64,
        holdover_ms: u64,
    ) -> Loop {
        let (tx, mut rx) = mpsc::channel(64);
        let (offset_tx, offset_rx) = watch::channel(None);
        let (step_tx, step_rx) = watch::channel(StepLedger::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(RwLock::new(ServerState::default()));
        let status = Arc::new(RwLock::new(DaemonStatus::new()));
        let ready = Arc::new(AtomicBool::new(false));
        let params = SelectionParams {
            min_sources,
            configured_sources: configured,
            initial_sync_wait: Duration::from_millis(initial_wait_ms),
            tick: Duration::from_millis(20),
            no_peer_holdover: Duration::from_millis(holdover_ms),
            metrics_enabled: false,
        };
        let task = {
            let (state, status, ready) =
                (Arc::clone(&state), Arc::clone(&status), Arc::clone(&ready));
            tokio::spawn(async move {
                selection_loop(
                    params,
                    &mut rx,
                    step_rx,
                    &offset_tx,
                    shutdown_rx,
                    state,
                    status,
                    ready,
                )
                .await;
            })
        };
        Loop {
            tx,
            offset_rx,
            step_tx,
            shutdown_tx,
            state,
            status,
            ready,
            task,
        }
    }

    impl Loop {
        async fn send(&self, m: StampedMeasurement) {
            self.tx.send(m).await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        fn published(&self) -> Option<SelectedOffset> {
            *self.offset_rx.borrow()
        }
        async fn stratum(&self) -> u8 {
            self.state.read().await.stratum
        }
        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Relaxed)
        }
        async fn stop(self) {
            let _ = self.shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(2), self.task)
                .await
                .expect("selection loop did not stop")
                .unwrap();
        }
    }

    fn fresh(n: u8, offset_ms: i64, valid_for: Duration) -> StampedMeasurement {
        let mut m = ntp_measurement(n, offset_ms, Instant::now(), Duration::from_millis(1));
        m.started_at = Instant::now();
        m.finished_at = m.started_at;
        m.valid_for = Some(valid_for);
        m
    }

    const LONG: Duration = Duration::from_secs(600);

    #[tokio::test]
    async fn loop_gates_first_correction_until_sources_agree() {
        let l = spawn_loop(2, 3, 60_000, 60_000);
        l.send(fresh(1, 50, LONG)).await;
        assert!(
            l.published().is_none(),
            "one source must not decide the first correction"
        );
        assert_eq!(l.stratum().await, 16);
        assert!(!l.is_ready());

        l.send(fresh(2, 51, LONG)).await;
        let published = l.published().expect("published once two sources agree");
        assert!((published.offset.to_millis_f64() - 50.5).abs() < 1.0);
        assert_eq!(published.ledger_sequence, 0);
        assert_eq!(l.stratum().await, 3);
        assert!(l.is_ready());
        {
            let st = l.status.read().await;
            assert!(st.clock.synchronized);
            assert_eq!(st.clock.stratum, 3);
            assert_eq!(st.sources.len(), 2);
            assert_eq!(st.sources.iter().filter(|s| s.selected).count(), 1);
        }
        l.stop().await;
    }

    #[tokio::test]
    async fn loop_proceeds_with_fewer_sources_after_initial_wait() {
        let l = spawn_loop(2, 3, 100, 60_000);
        l.send(fresh(1, 20, LONG)).await;
        assert!(l.published().is_none());
        tokio::time::sleep(Duration::from_millis(120)).await;
        l.send(fresh(1, 20, LONG)).await;
        assert!(
            l.published().is_some(),
            "lone survivor accepted after the wait"
        );
        l.stop().await;
    }

    #[tokio::test]
    async fn loop_unsynchronizes_when_all_sources_expire() {
        let l = spawn_loop(1, 1, 0, 60_000);
        l.send(fresh(1, 5, Duration::from_millis(150))).await;
        assert_eq!(l.stratum().await, 3);
        assert!(l.is_ready());

        // No more measurements: the periodic tick must notice the expiry.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let state = *l.state.read().await;
        assert_eq!(state, ServerState::default(), "back to stratum 16 / LI=3");
        assert!(!l.is_ready(), "/ready must go false in holdover");
        assert!(!l.status.read().await.clock.synchronized);
        l.stop().await;
    }

    #[tokio::test]
    async fn loop_unsynchronizes_after_no_peer_holdover() {
        let l = spawn_loop(1, 3, 0, 400);
        l.send(fresh(1, 0, LONG)).await;
        assert_eq!(l.stratum().await, 3);
        // Two more sources that agree with nobody: no majority, no peer.
        l.send(fresh(2, 500, LONG)).await;
        l.send(fresh(3, -500, LONG)).await;
        assert_eq!(
            l.stratum().await,
            3,
            "within holdover the last state is kept"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(l.stratum().await, 16);
        assert!(!l.is_ready());
        l.stop().await;
    }

    #[tokio::test]
    async fn loop_never_publishes_unfit_sources() {
        let l = spawn_loop(1, 1, 0, 60_000);
        let mut m = fresh(1, 5, LONG);
        m.measurement.stratum = 16;
        l.send(m).await;
        let mut m = fresh(1, 5, LONG);
        m.measurement.leap_indicator = LeapIndicator::AlarmUnsynchronized;
        l.send(m).await;
        assert!(l.published().is_none());
        assert_eq!(l.stratum().await, 16);
        assert!(!l.is_ready());
        l.stop().await;
    }

    #[tokio::test]
    async fn loop_publishes_majority_leap_and_current_ledger() {
        let l = spawn_loop(1, 3, 0, 60_000);
        let mut a = fresh(1, 1, LONG);
        a.measurement.leap_indicator = LeapIndicator::LastMinute61Seconds;
        l.send(a).await;
        assert_eq!(
            l.published().unwrap().leap,
            LeapIndicator::LastMinute61Seconds
        );

        // A step recorded by the discipline task is reflected in the next
        // published offset's ledger sequence.
        let t = Instant::now();
        l.step_tx
            .send_modify(|ledger| ledger.record(t, t, NtpDuration::from_millis(1)));
        let b = fresh(2, 1, LONG);
        l.send(b).await;
        let p = l.published().unwrap();
        assert_eq!(p.ledger_sequence, 1);
        // One of two truechimers announcing: no longer a majority.
        assert_eq!(p.leap, LeapIndicator::NoWarning);
        assert_eq!(
            l.state.read().await.leap_indicator,
            LeapIndicator::NoWarning
        );
        l.stop().await;
    }

    #[test]
    fn leap_requires_majority() {
        let t0 = Instant::now();
        let rtt = Duration::from_millis(1);
        let mut ms: Vec<SourceMeasurement> = (1..=3)
            .map(|n| ntp_measurement(n, 0, t0, rtt).measurement)
            .collect();
        let ids: Vec<SourceId> = ms.iter().map(|m| m.id.clone()).collect();
        ms[0].leap_indicator = LeapIndicator::LastMinute61Seconds;
        assert_eq!(vote_leap(&ms, &ids), LeapIndicator::NoWarning);
        ms[1].leap_indicator = LeapIndicator::LastMinute61Seconds;
        assert_eq!(vote_leap(&ms, &ids), LeapIndicator::LastMinute61Seconds);
        // Falsetickers do not vote.
        assert_eq!(vote_leap(&ms, &ids[2..]), LeapIndicator::NoWarning);
    }

    #[test]
    fn initial_sync_waits_for_min_sources() {
        let t0 = Instant::now();
        let mut sel = SelectionState::new(2, 4, Duration::from_secs(60));
        sel.first_measurement_at = Some(t0);
        // One source answering first cannot decide the initial step...
        assert!(!sel.initial_sync_allowed(1, t0 + Duration::from_secs(1)));
        // ...two agreeing sources can.
        assert!(sel.initial_sync_allowed(2, t0 + Duration::from_secs(1)));
        // After the wait, a lone survivor is accepted.
        assert!(sel.initial_sync_allowed(1, t0 + Duration::from_secs(61)));
        // Once synced, corrections are no longer gated.
        sel.published = true;
        assert!(sel.initial_sync_allowed(1, t0));
    }

    #[test]
    fn min_sources_capped_at_configured() {
        let sel = SelectionState::new(3, 1, Duration::from_secs(60));
        assert_eq!(sel.required_sources(), 1);
        let sel = SelectionState::new(5, 0, Duration::from_secs(60));
        assert_eq!(sel.required_sources(), 1);
    }

    #[test]
    fn holdover_expires_when_cache_empty_or_peer_lost_too_long() {
        let t0 = Instant::now();
        let mut sel = SelectionState::new(1, 1, Duration::from_secs(60));
        sel.last_peer_at = Some(t0);
        assert!(sel.holdover_expired(true, t0));
        assert!(!sel.holdover_expired(false, t0 + Duration::from_secs(60)));
        assert!(sel.holdover_expired(false, t0 + NO_PEER_HOLDOVER));
    }

    #[test]
    fn synced_state_saturates_and_uses_upstream_address_as_refid() {
        let mut m = ntp_measurement(7, 0, Instant::now(), Duration::from_millis(1)).measurement;
        m.root_delay = NtpDuration::from_seconds_f64(70_000.0);
        m.root_dispersion = NtpDuration::from_seconds_f64(70_000.0);
        let state = synced_server_state(&m, 0.001, LeapIndicator::NoWarning);
        assert_eq!(state.root_delay, u32::MAX);
        assert_eq!(state.root_dispersion, u32::MAX);
        assert_eq!(state.stratum, 3);
        assert_eq!(state.reference_id, u32::from(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(state.leap_indicator, LeapIndicator::NoWarning);
    }

    fn ntp_measurement(
        n: u8,
        offset_ms: i64,
        started_at: Instant,
        rtt: Duration,
    ) -> StampedMeasurement {
        StampedMeasurement {
            started_at,
            finished_at: started_at + rtt,
            valid_for: Some(Duration::from_secs(128)),
            measurement: SourceMeasurement {
                id: SourceId::Ntp {
                    address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 123),
                    reference_id: u32::from(n),
                },
                offset: NtpDuration::from_millis(offset_ms),
                delay: NtpDuration::from_millis(10),
                dispersion: NtpDuration::from_millis(1),
                jitter: 0.001,
                stratum: 2,
                leap_indicator: LeapIndicator::NoWarning,
                root_delay: NtpDuration::from_millis(5),
                root_dispersion: NtpDuration::from_millis(1),
                time: NtpTimestamp::ZERO,
            },
        }
    }

    fn cache_of(items: Vec<StampedMeasurement>) -> HashMap<String, StampedMeasurement> {
        items
            .into_iter()
            .map(|m| (m.measurement.id.to_string(), m))
            .collect()
    }

    /// The production failure: three sources report +130ms, the servo steps
    /// +130ms on the first selection, then the two cached measurements from
    /// the other sources are re-selected. Before the ledger they re-elected
    /// +130ms and the clock was stepped again (and again), doubling the error
    /// every round. Now they must read ~0 and no further step can result.
    #[test]
    fn stale_cache_is_corrected_after_step() {
        let t0 = Instant::now();
        let rtt = Duration::from_millis(10);
        let mut cache = cache_of(vec![
            ntp_measurement(1, 130, t0, rtt),
            ntp_measurement(2, 131, t0 + Duration::from_millis(1), rtt),
            ntp_measurement(3, 129, t0 + Duration::from_millis(2), rtt),
        ]);

        // Before the step, selection sees the real +130ms consensus.
        let ledger = StepLedger::new();
        let before = usable_measurements(&mut cache, &ledger, t0 + Duration::from_millis(20));
        assert_eq!(before.len(), 3);
        let sel = select_sources(&before);
        assert!((sel.system_offset.to_millis_f64() - 130.0).abs() < 2.0);

        // The discipline task steps the clock by the selected offset.
        let mut ledger = StepLedger::new();
        let step_at = t0 + Duration::from_millis(50);
        ledger.record(
            step_at,
            step_at + Duration::from_micros(30),
            sel.system_offset,
        );

        // Re-running selection over the same cache must now show the residual only.
        let after = usable_measurements(&mut cache, &ledger, t0 + Duration::from_millis(60));
        assert_eq!(
            after.len(),
            3,
            "pre-step measurements stay usable, corrected"
        );
        let sel2 = select_sources(&after);
        assert!(
            sel2.system_offset.to_millis_f64().abs() < 2.0,
            "stale cache must not re-elect the old offset, got {}ms",
            sel2.system_offset.to_millis_f64()
        );
        assert!(
            sel2.system_offset.abs() < NtpDuration::from_millis(128),
            "residual must be below the step threshold so no second step occurs"
        );
    }

    #[test]
    fn measurement_spanning_step_is_evicted() {
        let t0 = Instant::now();
        let mut cache = cache_of(vec![
            ntp_measurement(1, 130, t0, Duration::from_millis(100)), // spans the step
            ntp_measurement(
                2,
                131,
                t0 + Duration::from_millis(200),
                Duration::from_millis(10),
            ),
        ]);
        let mut ledger = StepLedger::new();
        let step_at = t0 + Duration::from_millis(50);
        ledger.record(
            step_at,
            step_at + Duration::from_micros(30),
            NtpDuration::from_millis(130),
        );

        let usable = usable_measurements(&mut cache, &ledger, t0 + Duration::from_millis(300));
        assert_eq!(usable.len(), 1);
        assert_eq!(
            cache.len(),
            1,
            "spanning entry is removed from the cache for good"
        );
        assert!(cache.keys().all(|k| k.ends_with("10.0.0.2:123")));
        // Taken after the step: untouched.
        assert_eq!(usable[0].offset, NtpDuration::from_millis(131));
    }

    #[test]
    fn expired_measurement_is_evicted() {
        let t0 = Instant::now();
        let mut cache = cache_of(vec![
            ntp_measurement(1, 5, t0, Duration::from_millis(10)),
            ntp_measurement(
                2,
                6,
                t0 + Duration::from_secs(100),
                Duration::from_millis(10),
            ),
        ]);
        let ledger = StepLedger::new();
        // 130s later: source 1 (valid for 128s) has gone silent too long.
        let usable = usable_measurements(&mut cache, &ledger, t0 + Duration::from_secs(130));
        assert_eq!(usable.len(), 1);
        assert!(cache.keys().all(|k| k.ends_with("10.0.0.2:123")));
    }
}
