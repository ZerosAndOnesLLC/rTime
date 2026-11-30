//! Per-source NTP client task.
//!
//! Each configured source gets one task that resolves the source name, polls
//! the server, and forwards measurements to the selection loop. The task is
//! self-healing: resolution failures, unreachable servers and Kiss-o'-Death
//! replies are handled with backoff inside the task instead of aborting the
//! daemon.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use rtime_core::source::{SourceId, SourceMeasurement};
use rtime_core::steps::StepLedger;
use rtime_core::timestamp::{NtpDuration, NtpTimestamp};
use rtime_metrics::instruments;
use rtime_ntp::client::{self, ClientError};
use rtime_ntp::kiss_code::KissCode;
use rtime_ntp::packet::{NTP_HEADER_SIZE, NtpPacket};
use rtime_ntp::poll::PollInterval;

use crate::measurement::StampedMeasurement;

/// Default NTP port used when the source address has none.
const NTP_PORT: u16 = 123;

/// Number of initial burst queries at a fast interval (counted as attempts,
/// successful or not, so an unreachable source leaves the burst).
const INITIAL_BURST_COUNT: u32 = 4;

/// Interval between initial burst queries (seconds).
const INITIAL_BURST_INTERVAL_SECS: u64 = 8;

/// Socket read timeout (seconds).
const RECV_TIMEOUT_SECS: u64 = 5;

/// A measurement stays usable for this many missed polls before the selection
/// loop stops considering the source. Mirrors NTP's 8-bit reachability
/// register: a source that has not answered for eight polls is unreachable.
const MEASUREMENT_TTL_POLLS: u32 = 8;

/// Consecutive failed polls against one address before the task moves on to
/// the next resolved address (or re-resolves the name).
const FAILURES_BEFORE_ROTATE: u32 = 3;

/// Hostname sources are re-resolved at least this often so retired servers
/// and rotating pool members are picked up without a restart.
const RERESOLVE_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Initial / maximum delay between failed DNS resolution attempts.
const RESOLVE_BACKOFF_INITIAL: Duration = Duration::from_secs(5);
const RESOLVE_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// How long to stop polling a server that answered with KoD DENY or RSTR
/// (RFC 5905 §7.4 says to demobilize; an appliance retries much later
/// instead so a policy change upstream does not require a restart).
const KOD_DENY_HOLDOFF: Duration = Duration::from_secs(6 * 3600);

/// Minimum poll exponent honoured after a KoD RATE (RFC 5905 recommends
/// backing off; 2^6 = 64 s is the pool.ntp.org guidance).
const KOD_RATE_MIN_POLL: i8 = 6;

/// Adaptive poll hysteresis: consecutive "stable" samples needed to lengthen
/// the poll interval, and "unstable" weight needed to shorten it.
const POLL_ADJUST_LIMIT: i32 = 4;

/// Offsets beyond this (ms) snap the poll interval back to `min_poll`.
const POLL_RESET_OFFSET_MS: f64 = 128.0;

/// Floor of the stability threshold (ms) used for adaptive polling.
const POLL_STABLE_FLOOR_MS: f64 = 1.0;

/// Clock filter window (RFC 5905 §10: eight samples).
const FILTER_SIZE: usize = 8;

/// Frequency tolerance used to age filter samples (RFC 5905 PHI, 15 PPM).
const PHI: f64 = 15e-6;

/// Assumed local clock read precision (seconds) for the sample error budget.
const LOCAL_PRECISION_SECS: f64 = 1e-6;

/// One raw exchange kept in the clock filter, with the monotonic window it
/// was taken in so the selection loop can reconcile it with clock steps.
#[derive(Clone, Debug)]
struct FilterSample {
    started_at: Instant,
    finished_at: Instant,
    offset: NtpDuration,
    delay: NtpDuration,
    /// Sample error budget in seconds (precisions + PHI * round trip).
    dispersion_secs: f64,
    result: client::NtpResult,
}

/// Per-source RFC 5905 §10 style clock filter: keeps the last
/// [`FILTER_SIZE`] samples and selects the one with the smallest
/// synchronization distance (delay/2 + dispersion, the dispersion growing at
/// PHI with the sample's age). This suppresses the "popcorn spikes" caused by
/// a single delayed or asymmetric exchange.
///
/// The selected sample is forwarded with its own monotonic window, so
/// selecting an older sample stays correct with respect to the step ledger.
/// The window is cleared after every clock step so pre- and post-step offsets
/// are never compared.
#[derive(Default)]
struct SampleFilter {
    samples: VecDeque<FilterSample>,
}

impl SampleFilter {
    fn clear(&mut self) {
        self.samples.clear();
    }

    fn push(&mut self, sample: FilterSample) {
        if self.samples.len() == FILTER_SIZE {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    fn distance(sample: &FilterSample, now: Instant) -> f64 {
        let age = now
            .saturating_duration_since(sample.finished_at)
            .as_secs_f64();
        sample.delay.abs().to_seconds_f64() / 2.0 + sample.dispersion_secs + PHI * age
    }

    /// The best sample and the filter jitter (seconds): the RMS of the
    /// window's offsets relative to the best one.
    fn best(&self, now: Instant) -> Option<(&FilterSample, f64)> {
        let best = self
            .samples
            .iter()
            .min_by(|a, b| Self::distance(a, now).total_cmp(&Self::distance(b, now)))?;
        let n = self.samples.len();
        let jitter = if n > 1 {
            let best_offset = best.offset.to_seconds_f64();
            let sum: f64 = self
                .samples
                .iter()
                .map(|s| (s.offset.to_seconds_f64() - best_offset).powi(2))
                .sum();
            (sum / (n - 1) as f64).sqrt()
        } else {
            0.0
        };
        Some((best, jitter))
    }
}

/// Timing parameters of a client task. Production uses
/// [`ClientTimings::PRODUCTION`]; tests scale everything down so the real
/// loop can be exercised in milliseconds.
#[derive(Debug, Clone, Copy)]
struct ClientTimings {
    /// Length of one poll "second": poll interval = 2^exponent * unit.
    unit: Duration,
    burst_interval: Duration,
    recv_timeout: Duration,
    resolve_backoff_initial: Duration,
    resolve_backoff_max: Duration,
    kod_deny_holdoff: Duration,
}

impl ClientTimings {
    const PRODUCTION: Self = Self {
        unit: Duration::from_secs(1),
        burst_interval: Duration::from_secs(INITIAL_BURST_INTERVAL_SECS),
        recv_timeout: Duration::from_secs(RECV_TIMEOUT_SECS),
        resolve_backoff_initial: RESOLVE_BACKOFF_INITIAL,
        resolve_backoff_max: RESOLVE_BACKOFF_MAX,
        kod_deny_holdoff: KOD_DENY_HOLDOFF,
    };

    /// The current poll interval as a duration.
    fn poll(&self, poll: &PollInterval) -> Duration {
        self.unit
            .saturating_mul(u32::try_from(poll.interval_secs()).unwrap_or(u32::MAX))
    }

    /// Delay before the next attempt after a failed poll.
    fn after_failure(&self, in_burst: bool, poll: &PollInterval) -> Duration {
        if in_burst {
            self.burst_interval
        } else {
            self.poll(poll)
        }
    }
}

/// A configured source: a hostname or IP literal plus port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpec {
    pub host: String,
    pub port: u16,
}

impl SourceSpec {
    /// Whether the host is an IP literal (no DNS needed).
    fn literal_ip(&self) -> Option<IpAddr> {
        self.host.parse::<IpAddr>().ok()
    }
}

/// Parse a source address.
///
/// Accepted forms: `host`, `host:port`, `1.2.3.4`, `1.2.3.4:port`,
/// `2001:db8::1` (bare IPv6 literal, default port) and `[2001:db8::1]:port`.
pub fn parse_source_spec(address: &str) -> Result<SourceSpec> {
    let address = address.trim();
    if address.is_empty() {
        bail!("empty source address");
    }

    // Full socket address (IPv4 with port or bracketed IPv6 with port).
    if let Ok(sa) = address.parse::<SocketAddr>() {
        return Ok(SourceSpec {
            host: sa.ip().to_string(),
            port: sa.port(),
        });
    }
    // Bare IP literal (covers unbracketed IPv6).
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Ok(SourceSpec {
            host: ip.to_string(),
            port: NTP_PORT,
        });
    }
    // Bracketed IPv6 without a port: "[::1]".
    if let Some(inner) = address.strip_prefix('[').and_then(|a| a.strip_suffix(']')) {
        let ip: Ipv6Addr = inner
            .parse()
            .with_context(|| format!("invalid IPv6 literal: {address}"))?;
        return Ok(SourceSpec {
            host: ip.to_string(),
            port: NTP_PORT,
        });
    }
    // hostname[:port]
    match address.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port: u16 = port
                .parse()
                .with_context(|| format!("invalid port in source address: {address}"))?;
            if host.is_empty() {
                bail!("missing host in source address: {address}");
            }
            Ok(SourceSpec {
                host: host.to_string(),
                port,
            })
        }
        Some(_) => bail!("invalid source address: {address}"),
        None => Ok(SourceSpec {
            host: address.to_string(),
            port: NTP_PORT,
        }),
    }
}

/// Resolve a source to its candidate socket addresses (async, non-blocking).
async fn resolve(spec: &SourceSpec) -> Result<Vec<SocketAddr>> {
    if let Some(ip) = spec.literal_ip() {
        return Ok(vec![SocketAddr::new(ip, spec.port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((spec.host.as_str(), spec.port))
        .await
        .with_context(|| format!("failed to resolve {}", spec.host))?
        .collect();
    if addrs.is_empty() {
        bail!("no addresses found for {}", spec.host);
    }
    Ok(addrs)
}

/// Create a UDP socket of the right address family, connected to `addr`, so
/// the kernel discards datagrams from any other sender.
async fn connect_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let bind: SocketAddr = match addr {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(bind)
        .await
        .context("failed to bind NTP client UDP socket")?;
    socket
        .connect(addr)
        .await
        .with_context(|| format!("failed to connect NTP client socket to {addr}"))?;
    // Kernel receive timestamps (T4); userspace fallback if unavailable.
    if let Err(e) = rtime_net::udp::enable_rx_timestamps(&socket) {
        debug!("Kernel receive timestamps unavailable for {}: {}", addr, e);
    }
    Ok(socket)
}

/// Why a single poll failed; drives the backoff decision.
#[derive(Debug)]
enum QueryError {
    /// The server sent a Kiss-o'-Death packet.
    Kod(KissCode),
    /// No valid reply before the deadline, or a send/receive error.
    Failed(anyhow::Error),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kod(code) => write!(f, "Kiss-o'-Death {code:?}"),
            Self::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

/// Run an async NTP client task that periodically polls an upstream server
/// and sends measurements on the provided channel.
///
/// The task resolves `address` itself (retrying with backoff, never fatal),
/// performs an initial burst of fast queries, then polls adaptively between
/// `min_poll` and `max_poll` (log2 seconds). Failures back off towards
/// `max_poll`; KoD RATE lengthens the poll and KoD DENY/RSTR suspends polling
/// for [`KOD_DENY_HOLDOFF`].
///
/// Respects the shutdown signal and exits cleanly when triggered.
pub async fn run_ntp_client(
    address: String,
    measurement_tx: mpsc::Sender<StampedMeasurement>,
    step_rx: watch::Receiver<StepLedger>,
    shutdown: watch::Receiver<bool>,
    metrics_enabled: bool,
    min_poll: i8,
    max_poll: i8,
) -> Result<()> {
    run_client(
        ClientTimings::PRODUCTION,
        address,
        measurement_tx,
        step_rx,
        shutdown,
        metrics_enabled,
        min_poll,
        max_poll,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_client(
    timings: ClientTimings,
    address: String,
    measurement_tx: mpsc::Sender<StampedMeasurement>,
    step_rx: watch::Receiver<StepLedger>,
    mut shutdown: watch::Receiver<bool>,
    metrics_enabled: bool,
    min_poll: i8,
    max_poll: i8,
) -> Result<()> {
    let spec = parse_source_spec(&address)?;
    let mut poll = PollInterval::with_bounds(min_poll, max_poll);

    info!(
        "NTP client started for {} (poll interval: {}s-{}s)",
        address,
        1u64 << (poll.min_exponent() as u32),
        1u64 << (poll.max_exponent() as u32),
    );

    let mut client = SourceClient::new(spec, timings);
    let mut attempts: u64 = 0;
    let mut filter = SampleFilter::default();
    let mut filter_addr: Option<SocketAddr> = None;
    let mut filter_ledger_seq = step_rx.borrow().sequence();
    let mut stability: i32 = 0;

    loop {
        // Make sure we have a connected socket (resolving if needed).
        let wait = client.ensure_connected().await.err();

        let interval = if let Some(delay) = wait {
            delay
        } else {
            let (server_addr, socket) = client
                .current()
                .ok_or_else(|| anyhow!("no connected socket after ensure_connected"))?;
            let peer_label = server_addr.to_string();
            let in_burst = attempts < u64::from(INITIAL_BURST_COUNT);
            attempts += 1;

            // Bracket the exchange on the monotonic clock so the selection
            // loop can tell whether a clock step landed inside it.
            let started_at = Instant::now();
            let outcome = query_server(socket, timings.recv_timeout).await;
            if metrics_enabled {
                instruments::increment_ntp_packets_sent();
            }

            match outcome {
                Ok(result) => {
                    client.record_success();
                    let finished_at = Instant::now();

                    debug!(
                        "NTP response from {}: offset={:+.3}ms delay={:.3}ms stratum={}",
                        server_addr,
                        result.offset.to_millis_f64(),
                        result.delay.to_millis_f64(),
                        result.stratum,
                    );

                    if metrics_enabled {
                        instruments::increment_ntp_packets_received();
                        instruments::record_ntp_source_offset(
                            &peer_label,
                            result.offset.to_seconds_f64(),
                        );
                        instruments::record_ntp_source_delay(
                            &peer_label,
                            result.delay.to_seconds_f64(),
                        );
                    }

                    // A different server or a clock step invalidates the
                    // filter window.
                    let ledger_seq = step_rx.borrow().sequence();
                    if filter_addr != Some(server_addr) || ledger_seq != filter_ledger_seq {
                        filter.clear();
                        filter_addr = Some(server_addr);
                        filter_ledger_seq = ledger_seq;
                    }

                    // Sample error budget: server + local precision plus the
                    // frequency tolerance over the round trip (RFC 5905 §8).
                    // Root dispersion is accounted separately, so it must not
                    // be folded in here.
                    let dispersion_secs = 2f64.powi(i32::from(result.precision))
                        + LOCAL_PRECISION_SECS
                        + PHI * result.delay.abs().to_seconds_f64();
                    filter.push(FilterSample {
                        started_at,
                        finished_at,
                        offset: result.offset,
                        delay: result.delay,
                        dispersion_secs,
                        result,
                    });
                    let now = Instant::now();
                    let Some((best, jitter_secs)) = filter.best(now) else {
                        continue;
                    };

                    if !in_burst {
                        adapt_poll(
                            &mut poll,
                            &mut stability,
                            best.offset.to_millis_f64(),
                            jitter_secs * 1000.0,
                        );
                    }
                    let interval = if in_burst {
                        timings.burst_interval
                    } else {
                        timings.poll(&poll)
                    };

                    let age = now.saturating_duration_since(best.finished_at);
                    let measurement = SourceMeasurement {
                        id: SourceId::Ntp {
                            address: server_addr,
                            reference_id: best.result.reference_id,
                        },
                        offset: best.offset,
                        delay: best.delay,
                        dispersion: NtpDuration::from_seconds_f64(
                            best.dispersion_secs + PHI * age.as_secs_f64(),
                        ),
                        jitter: jitter_secs,
                        stratum: best.result.stratum,
                        // Leap warnings must be current, not from the
                        // (possibly older) best sample.
                        leap_indicator: filter
                            .samples
                            .back()
                            .map_or(best.result.leap_indicator, |s| s.result.leap_indicator),
                        root_delay: best.result.root_delay,
                        root_dispersion: best.result.root_dispersion,
                        time: NtpTimestamp::now(),
                    };
                    let ttl = timings
                        .poll(&poll)
                        .max(timings.burst_interval)
                        .saturating_mul(MEASUREMENT_TTL_POLLS);
                    let stamped = StampedMeasurement {
                        started_at: best.started_at,
                        finished_at: best.finished_at,
                        // Validity counts from now, not from when the (possibly
                        // older) best sample was taken.
                        valid_for: Some(age + ttl),
                        measurement,
                    };

                    if let Err(e) = measurement_tx.send(stamped).await {
                        warn!("Failed to send measurement (receiver dropped): {}", e);
                        break;
                    }

                    interval
                }
                Err(QueryError::Kod(code)) => {
                    if metrics_enabled {
                        instruments::increment_ntp_packets_dropped();
                    }
                    match code {
                        KissCode::Rate => {
                            let next = (poll.exponent() + 1).max(KOD_RATE_MIN_POLL);
                            poll.set_exponent(next);
                            warn!(
                                "{} sent KoD RATE; increasing poll interval to {}s",
                                server_addr,
                                poll.interval_secs()
                            );
                            timings.poll(&poll)
                        }
                        KissCode::Deny | KissCode::Rstr => {
                            error!(
                                "{} sent KoD {:?} (access denied); suspending polling of this \
                                 server for {}s",
                                server_addr,
                                code,
                                timings.kod_deny_holdoff.as_secs()
                            );
                            client.rotate();
                            timings.kod_deny_holdoff
                        }
                        other => {
                            debug!(
                                "{} sent KoD {:?}; treating as a failed poll",
                                server_addr, other
                            );
                            client.record_failure();
                            poll.increase();
                            timings.after_failure(in_burst, &poll)
                        }
                    }
                }
                Err(QueryError::Failed(e)) => {
                    if metrics_enabled {
                        instruments::increment_ntp_packets_dropped();
                    }
                    let failures = client.record_failure();
                    // Log the first failure and then only occasionally, so an
                    // unreachable source cannot flood the log.
                    if failures == 1 || failures.is_power_of_two() {
                        warn!(
                            "NTP query to {} failed ({} consecutive): {}",
                            server_addr, failures, e
                        );
                    } else {
                        debug!("NTP query to {} failed: {}", server_addr, e);
                    }
                    if !in_burst {
                        // Exponential backoff towards max_poll.
                        poll.increase();
                    }
                    timings.after_failure(in_burst, &poll)
                }
            }
        };

        // Wait for the next poll interval, or shutdown.
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    info!("NTP client for {} shutting down", address);
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Adaptive polling with hysteresis (in the spirit of RFC 5905's poll-adjust
/// "jiggle counter"): stable offsets lengthen the interval towards `max_poll`,
/// unstable ones shorten it towards `min_poll`, and a large offset snaps it
/// back to `min_poll`.
fn adapt_poll(poll: &mut PollInterval, stability: &mut i32, offset_ms: f64, jitter_ms: f64) {
    if offset_ms.abs() > POLL_RESET_OFFSET_MS {
        poll.reset();
        *stability = 0;
        return;
    }
    let threshold = (4.0 * jitter_ms).max(POLL_STABLE_FLOOR_MS);
    if offset_ms.abs() <= threshold {
        *stability += 1;
    } else {
        *stability -= 2;
    }
    if *stability >= POLL_ADJUST_LIMIT {
        poll.increase();
        *stability = 0;
    } else if *stability <= -POLL_ADJUST_LIMIT {
        poll.decrease();
        *stability = 0;
    }
}

/// Resolution and socket state for one configured source.
struct SourceClient {
    spec: SourceSpec,
    addrs: Vec<SocketAddr>,
    index: usize,
    socket: Option<(SocketAddr, UdpSocket)>,
    resolved_at: Option<Instant>,
    resolve_backoff: Duration,
    consecutive_failures: u32,
    timings: ClientTimings,
}

impl SourceClient {
    fn new(spec: SourceSpec, timings: ClientTimings) -> Self {
        Self {
            spec,
            addrs: Vec::new(),
            index: 0,
            socket: None,
            resolved_at: None,
            resolve_backoff: timings.resolve_backoff_initial,
            consecutive_failures: 0,
            timings,
        }
    }

    fn current(&self) -> Option<(SocketAddr, &UdpSocket)> {
        self.socket.as_ref().map(|(a, s)| (*a, s))
    }

    /// Ensure a connected socket exists. On failure returns how long to wait
    /// before trying again.
    async fn ensure_connected(&mut self) -> std::result::Result<(), Duration> {
        let stale = self.spec.literal_ip().is_none()
            && self
                .resolved_at
                .is_some_and(|t| t.elapsed() >= RERESOLVE_INTERVAL);
        if stale && self.consecutive_failures == 0 {
            // Periodic refresh while healthy: only swap if our address vanished.
            if let Ok(addrs) = resolve(&self.spec).await {
                self.resolved_at = Some(Instant::now());
                let current = self.socket.as_ref().map(|(a, _)| *a);
                if current.is_some_and(|c| !addrs.contains(&c)) {
                    info!(
                        "{} no longer resolves to {:?}; switching address",
                        self.spec.host, current
                    );
                    self.socket = None;
                    self.index = 0;
                }
                self.addrs = addrs;
            }
        }

        if self.socket.is_some() {
            return Ok(());
        }

        if self.addrs.is_empty() || self.index >= self.addrs.len() {
            match resolve(&self.spec).await {
                Ok(addrs) => {
                    debug!("Resolved {} to {:?}", self.spec.host, addrs);
                    self.addrs = addrs;
                    self.index = 0;
                    self.resolved_at = Some(Instant::now());
                    self.resolve_backoff = self.timings.resolve_backoff_initial;
                }
                Err(e) => {
                    let delay = self.resolve_backoff;
                    warn!(
                        "Cannot resolve NTP source {} ({:#}); retrying in {}s",
                        self.spec.host,
                        e,
                        delay.as_secs()
                    );
                    self.resolve_backoff = (delay * 2).min(self.timings.resolve_backoff_max);
                    return Err(delay);
                }
            }
        }

        // Try each remaining address until one gives us a socket.
        while self.index < self.addrs.len() {
            let addr = self.addrs[self.index];
            match connect_socket(addr).await {
                Ok(socket) => {
                    info!("NTP source {} using {}", self.spec.host, addr);
                    self.socket = Some((addr, socket));
                    self.consecutive_failures = 0;
                    return Ok(());
                }
                Err(e) => {
                    debug!("Skipping {} for {}: {:#}", addr, self.spec.host, e);
                    self.index += 1;
                }
            }
        }

        // Every address failed to connect (e.g. no route for that family).
        let delay = self.resolve_backoff;
        warn!(
            "No usable address for NTP source {}; retrying in {}s",
            self.spec.host,
            delay.as_secs()
        );
        self.resolve_backoff = (delay * 2).min(self.timings.resolve_backoff_max);
        Err(delay)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.resolve_backoff = self.timings.resolve_backoff_initial;
    }

    /// Count a failed poll. After [`FAILURES_BEFORE_ROTATE`] in a row the next
    /// resolved address is tried (and the name re-resolved once the list is
    /// exhausted). Returns the running count of consecutive failures.
    fn record_failure(&mut self) -> u32 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self
            .consecutive_failures
            .is_multiple_of(FAILURES_BEFORE_ROTATE)
        {
            self.rotate();
        }
        self.consecutive_failures
    }

    /// Drop the current socket and move to the next address.
    fn rotate(&mut self) {
        self.socket = None;
        self.index += 1;
    }
}

/// Perform a single NTP exchange on a connected socket.
///
/// Stale datagrams left over from earlier polls are drained first, and any
/// reply that does not echo this poll's random cookie is discarded while we
/// keep waiting until the deadline, so one late or stray packet cannot fail
/// this poll (or every poll after it).
async fn query_server(
    socket: &UdpSocket,
    recv_timeout: Duration,
) -> std::result::Result<client::NtpResult, QueryError> {
    let mut buf = [0u8; 512];

    // Drain anything still queued from a previous (timed-out) poll.
    while socket.try_recv(&mut buf).is_ok() {}

    // A random cookie: unpredictable to off-path attackers and does not leak
    // the local clock (RFC 9109). T1 is recorded separately.
    let cookie = NtpTimestamp::from_raw(rand::random::<u64>());
    let request = client::build_request(cookie).serialize();

    let deadline = tokio::time::Instant::now() + recv_timeout;
    let t1 = NtpTimestamp::now();
    socket
        .send(&request)
        .await
        .context("failed to send NTP request")
        .map_err(QueryError::Failed)?;

    loop {
        let packet = match tokio::time::timeout_at(
            deadline,
            rtime_net::udp::recv_from_timestamped(socket, &mut buf),
        )
        .await
        {
            Err(_) => return Err(QueryError::Failed(anyhow!("NTP response timeout"))),
            Ok(Err(e)) => {
                return Err(QueryError::Failed(
                    anyhow::Error::new(e).context("failed to receive NTP response"),
                ));
            }
            Ok(Ok(packet)) => packet,
        };
        let len = packet.len;
        let t4 = packet.recv_time;

        if len < NTP_HEADER_SIZE {
            debug!("Ignoring short NTP datagram ({} bytes)", len);
            continue;
        }
        let Ok(response) = NtpPacket::parse(&buf[..len]) else {
            debug!("Ignoring unparseable NTP datagram");
            continue;
        };
        match client::process_response(&response, t1, t4, cookie) {
            Ok(result) => return Ok(result),
            Err(ClientError::KissOfDeath(code)) => return Err(QueryError::Kod(code)),
            Err(ClientError::OriginMismatch) => {
                debug!("Ignoring NTP reply with mismatched origin (stale or spoofed)");
            }
            Err(e) => {
                debug!("Ignoring invalid NTP reply: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtime_core::clock::LeapIndicator;
    use rtime_ntp::packet::NtpMode;

    #[test]
    fn parse_hostname_default_port() {
        let s = parse_source_spec("pool.ntp.org").unwrap();
        assert_eq!(s.host, "pool.ntp.org");
        assert_eq!(s.port, 123);
    }

    #[test]
    fn parse_hostname_with_port() {
        let s = parse_source_spec("time.example.com:1123").unwrap();
        assert_eq!(s.host, "time.example.com");
        assert_eq!(s.port, 1123);
    }

    #[test]
    fn parse_ipv4_forms() {
        assert_eq!(parse_source_spec("192.0.2.1").unwrap().port, 123);
        let s = parse_source_spec("192.0.2.1:124").unwrap();
        assert_eq!((s.host.as_str(), s.port), ("192.0.2.1", 124));
    }

    #[test]
    fn parse_ipv6_forms() {
        let bare = parse_source_spec("2001:db8::1").unwrap();
        assert_eq!((bare.host.as_str(), bare.port), ("2001:db8::1", 123));
        let bracket = parse_source_spec("[2001:db8::1]").unwrap();
        assert_eq!((bracket.host.as_str(), bracket.port), ("2001:db8::1", 123));
        let with_port = parse_source_spec("[2001:db8::1]:4123").unwrap();
        assert_eq!(
            (with_port.host.as_str(), with_port.port),
            ("2001:db8::1", 4123)
        );
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_source_spec("").is_err());
        assert!(parse_source_spec("host:notaport").is_err());
        assert!(parse_source_spec(":123").is_err());
    }

    fn sample(offset_ms: i64, delay_ms: i64, finished_at: Instant) -> FilterSample {
        FilterSample {
            started_at: finished_at,
            finished_at,
            offset: NtpDuration::from_millis(offset_ms),
            delay: NtpDuration::from_millis(delay_ms),
            dispersion_secs: 1e-6,
            result: client::NtpResult {
                offset: NtpDuration::from_millis(offset_ms),
                delay: NtpDuration::from_millis(delay_ms),
                stratum: 2,
                leap_indicator: LeapIndicator::NoWarning,
                root_delay: NtpDuration::ZERO,
                root_dispersion: NtpDuration::ZERO,
                reference_id: 0,
                precision: -20,
            },
        }
    }

    #[test]
    fn filter_rejects_popcorn_spike() {
        let now = Instant::now();
        let mut f = SampleFilter::default();
        f.push(sample(1, 10, now));
        f.push(sample(2, 11, now));
        // A delayed, asymmetric exchange: big offset, big delay.
        f.push(sample(80, 170, now));
        let (best, jitter) = f.best(now).unwrap();
        assert_eq!(best.offset, NtpDuration::from_millis(1));
        assert!(jitter > 0.0);
    }

    #[test]
    fn filter_prefers_fresh_samples_as_they_age() {
        let now = Instant::now();
        let mut f = SampleFilter::default();
        // Old sample with slightly lower delay vs a fresh one: after a day the
        // PHI growth (1.3 s) dominates and the fresh sample wins.
        f.push(sample(5, 10, now));
        f.push(sample(6, 12, now + Duration::from_secs(86_400)));
        let later = now + Duration::from_secs(86_400);
        let (best, _) = f.best(later).unwrap();
        assert_eq!(best.offset, NtpDuration::from_millis(6));
    }

    #[test]
    fn filter_window_is_bounded() {
        let now = Instant::now();
        let mut f = SampleFilter::default();
        for i in 0..20 {
            f.push(sample(i, 10, now));
        }
        assert_eq!(f.samples.len(), FILTER_SIZE);
    }

    #[test]
    fn adapt_poll_lengthens_when_stable_and_resets_on_large_offset() {
        let mut poll = PollInterval::with_bounds(4, 10);
        let mut stability = 0;
        for _ in 0..POLL_ADJUST_LIMIT {
            adapt_poll(&mut poll, &mut stability, 0.2, 0.1);
        }
        assert_eq!(poll.exponent(), 5);
        adapt_poll(&mut poll, &mut stability, 500.0, 0.1);
        assert_eq!(poll.exponent(), 4);
    }

    #[test]
    fn adapt_poll_shortens_when_unstable() {
        let mut poll = PollInterval::with_bounds(4, 10);
        poll.set_exponent(8);
        let mut stability = 0;
        adapt_poll(&mut poll, &mut stability, 50.0, 0.1);
        adapt_poll(&mut poll, &mut stability, 50.0, 0.1);
        assert_eq!(poll.exponent(), 7);
    }

    fn reply_for(request: &NtpPacket, origin: NtpTimestamp) -> [u8; 48] {
        let now = NtpTimestamp::now();
        NtpPacket {
            leap_indicator: LeapIndicator::NoWarning,
            version: 4,
            mode: NtpMode::Server,
            stratum: 2,
            poll: request.poll,
            precision: -20,
            root_delay: 0,
            root_dispersion: 0,
            reference_id: 0x7f00_0001,
            reference_ts: now,
            origin_ts: origin,
            receive_ts: now,
            transmit_ts: now,
        }
        .serialize()
    }

    // ── the real client loop against a scripted loopback server ─────────

    #[derive(Clone, Copy)]
    enum Reply {
        Normal,
        Silent,
        Kod(&'static [u8; 4]),
    }

    struct Scripted {
        addr: SocketAddr,
        requests: std::sync::Arc<std::sync::Mutex<Vec<Instant>>>,
    }

    /// A UDP server answering request `n` according to `script(n)`.
    async fn scripted(script: fn(usize) -> Reply) -> Scripted {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&requests);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, from)) = server.recv_from(&mut buf).await else {
                    return;
                };
                let n = {
                    let mut log = log.lock().unwrap();
                    log.push(Instant::now());
                    log.len() - 1
                };
                let request = NtpPacket::parse(&buf[..len]).unwrap();
                let reply = match script(n) {
                    Reply::Silent => continue,
                    Reply::Normal => reply_for(&request, request.transmit_ts),
                    Reply::Kod(code) => {
                        let mut kod =
                            NtpPacket::parse(&reply_for(&request, request.transmit_ts)).unwrap();
                        kod.stratum = 0;
                        kod.leap_indicator = LeapIndicator::AlarmUnsynchronized;
                        kod.reference_id = u32::from_be_bytes(*code);
                        kod.serialize()
                    }
                };
                let _ = server.send_to(&reply, from).await;
            }
        });
        Scripted { addr, requests }
    }

    impl Scripted {
        fn gaps_ms(&self) -> Vec<u128> {
            let r = self.requests.lock().unwrap();
            r.windows(2)
                .map(|w| w[1].duration_since(w[0]).as_millis())
                .collect()
        }
        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    /// Production behaviour scaled down: one poll "second" is 1 ms.
    const FAST: ClientTimings = ClientTimings {
        unit: Duration::from_millis(1),
        burst_interval: Duration::from_millis(5),
        recv_timeout: Duration::from_millis(20),
        resolve_backoff_initial: Duration::from_millis(5),
        resolve_backoff_max: Duration::from_millis(50),
        kod_deny_holdoff: Duration::from_millis(300),
    };

    struct Running {
        rx: mpsc::Receiver<StampedMeasurement>,
        shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<Result<()>>,
        _step_tx: watch::Sender<StepLedger>,
    }

    fn run(addr: SocketAddr, min_poll: i8, max_poll: i8) -> Running {
        let (tx, rx) = mpsc::channel(256);
        let (step_tx, step_rx) = watch::channel(StepLedger::new());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_client(
            FAST,
            addr.to_string(),
            tx,
            step_rx,
            shutdown_rx,
            false,
            min_poll,
            max_poll,
        ));
        Running {
            rx,
            shutdown,
            task,
            _step_tx: step_tx,
        }
    }

    impl Running {
        async fn stop(self) {
            let _ = self.shutdown.send(true);
            tokio::time::timeout(Duration::from_millis(500), self.task)
                .await
                .expect("client did not stop promptly")
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn loop_delivers_measurements_and_lengthens_poll_when_stable() {
        let srv = scripted(|_| Reply::Normal).await;
        let mut c = run(srv.addr, 2, 6);
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let mut got = Vec::new();
        while let Ok(m) = c.rx.try_recv() {
            got.push(m);
        }
        assert!(got.len() >= 6, "measurements: {}", got.len());
        for m in &got {
            assert!(
                matches!(m.measurement.id, SourceId::Ntp { address, .. } if address == srv.addr)
            );
            assert!(m.measurement.offset.to_millis_f64().abs() < 50.0);
            assert!(m.valid_for.is_some());
        }
        let gaps = srv.gaps_ms();
        assert!(gaps[..3].iter().all(|g| *g < 30), "burst gaps {gaps:?}");
        assert!(
            *gaps.iter().max().unwrap() >= 30,
            "stable source must lengthen its poll beyond min_poll (4 ms): {gaps:?}"
        );
        c.stop().await;
    }

    #[tokio::test]
    async fn loop_backs_off_to_max_poll_when_server_is_silent() {
        let srv = scripted(|_| Reply::Silent).await;
        let mut c = run(srv.addr, 2, 6);
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(
            c.rx.try_recv().is_err(),
            "no measurements from a silent server"
        );

        let gaps = srv.gaps_ms();
        // Burst attempts, then timeout (20 ms) + an interval doubling from
        // 8 ms up to max_poll (64 ms) -- never back to the 8 s burst forever.
        assert!(srv.count() < 20, "too many attempts: {}", srv.count());
        let last = *gaps.last().unwrap();
        assert!((75..=120).contains(&last), "capped at max_poll: {gaps:?}");
        assert!(gaps[4] < last, "backoff grows: {gaps:?}");
        c.stop().await;
    }

    #[tokio::test]
    async fn loop_kod_rate_raises_poll_to_at_least_64_units() {
        let srv = scripted(|n| {
            if n == 0 {
                Reply::Kod(b"RATE")
            } else {
                Reply::Normal
            }
        })
        .await;
        let c = run(srv.addr, 2, 10);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let gaps = srv.gaps_ms();
        assert!(
            !gaps.is_empty(),
            "client should resume after the RATE back-off"
        );
        assert!(
            gaps[0] >= 60,
            "RATE must lengthen the poll to >= 2^6: {gaps:?}"
        );
        c.stop().await;
    }

    #[tokio::test]
    async fn loop_kod_deny_suspends_polling_then_resumes() {
        let srv = scripted(|n| {
            if n == 0 {
                Reply::Kod(b"DENY")
            } else {
                Reply::Normal
            }
        })
        .await;
        let mut c = run(srv.addr, 2, 6);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(srv.count(), 1, "no polling during the DENY hold-off");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(srv.count() >= 2, "polling resumes after the hold-off");
        assert!(srv.gaps_ms()[0] >= 280);
        assert!(c.rx.recv().await.is_some());
        c.stop().await;
    }

    #[tokio::test]
    async fn loop_stops_promptly_during_a_long_wait() {
        let srv = scripted(|_| Reply::Kod(b"DENY")).await;
        let c = run(srv.addr, 2, 6);
        tokio::time::sleep(Duration::from_millis(50)).await;
        // In the 300 ms hold-off now; shutdown must not wait for it.
        let started = Instant::now();
        c.stop().await;
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn rotates_to_the_next_address_after_repeated_failures() {
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (live_addr, dead_addr) = (live.local_addr().unwrap(), dead.local_addr().unwrap());

        let mut client = SourceClient::new(parse_source_spec("example.invalid").unwrap(), FAST);
        client.addrs = vec![dead_addr, live_addr];
        client.resolved_at = Some(Instant::now());
        client.ensure_connected().await.unwrap();
        assert_eq!(client.current().unwrap().0, dead_addr);

        for _ in 0..FAILURES_BEFORE_ROTATE - 1 {
            client.record_failure();
            assert_eq!(client.current().unwrap().0, dead_addr);
        }
        client.record_failure();
        assert!(
            client.current().is_none(),
            "rotated away from the failing address"
        );
        client.ensure_connected().await.unwrap();
        assert_eq!(client.current().unwrap().0, live_addr);

        // A success resets the failure count.
        client.record_failure();
        client.record_success();
        client.record_failure();
        client.record_failure();
        assert_eq!(client.current().unwrap().0, live_addr);
    }

    #[test]
    fn production_timings_are_unchanged() {
        let t = ClientTimings::PRODUCTION;
        assert_eq!(t.burst_interval, Duration::from_secs(8));
        assert_eq!(t.recv_timeout, Duration::from_secs(5));
        assert_eq!(t.kod_deny_holdoff, Duration::from_secs(6 * 3600));
        let poll = PollInterval::with_bounds(6, 10);
        assert_eq!(t.poll(&poll), Duration::from_secs(64));
    }

    /// Regression: a stale reply queued ahead of the real one (the
    /// "off-by-one datagram" failure) must not fail the poll.
    #[tokio::test]
    async fn stale_reply_does_not_fail_poll() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client_socket = connect_socket(server_addr).await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, client_addr);
            let request = NtpPacket::parse(&buf[..len]).unwrap();
            // A late reply from an earlier poll arrives first...
            let stale = reply_for(&request, NtpTimestamp::new(1, 1));
            server.send_to(&stale, from).await.unwrap();
            // ...followed by the genuine reply.
            let good = reply_for(&request, request.transmit_ts);
            server.send_to(&good, from).await.unwrap();
        });

        let result = query_server(&client_socket, Duration::from_secs(5)).await;
        server_task.await.unwrap();
        assert!(result.is_ok(), "poll must succeed: {:?}", result.err());
    }

    /// Leftovers from a timed-out poll are drained before the next request.
    #[tokio::test]
    async fn queued_leftovers_are_drained() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client_socket = connect_socket(server_addr).await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        // Queue garbage on the client socket before the poll starts.
        server.send_to(&[0u8; 48], client_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            let request = NtpPacket::parse(&buf[..len]).unwrap();
            server
                .send_to(&reply_for(&request, request.transmit_ts), from)
                .await
                .unwrap();
        });

        let result = query_server(&client_socket, Duration::from_secs(5)).await;
        server_task.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn cookie_is_not_the_clock() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client_socket = connect_socket(server_addr).await.unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            let request = NtpPacket::parse(&buf[..len]).unwrap();
            let now = NtpTimestamp::now();
            let skew = now.seconds().abs_diff(request.transmit_ts.seconds());
            server
                .send_to(&reply_for(&request, request.transmit_ts), from)
                .await
                .unwrap();
            skew
        });

        query_server(&client_socket, Duration::from_secs(5))
            .await
            .unwrap();
        let skew = server_task.await.unwrap();
        // A random 64-bit cookie lands within a minute of "now" with
        // negligible probability.
        assert!(skew > 60, "transmit timestamp leaks the local clock");
    }

    #[tokio::test]
    async fn kod_is_reported() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client_socket = connect_socket(server_addr).await.unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            let request = NtpPacket::parse(&buf[..len]).unwrap();
            let mut kod = NtpPacket::parse(&reply_for(&request, request.transmit_ts)).unwrap();
            kod.stratum = 0;
            kod.reference_id = u32::from_be_bytes(*b"RATE");
            server.send_to(&kod.serialize(), from).await.unwrap();
        });

        let result = query_server(&client_socket, Duration::from_secs(5)).await;
        server_task.await.unwrap();
        assert!(matches!(result, Err(QueryError::Kod(KissCode::Rate))));
    }
}
