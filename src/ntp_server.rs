use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::{RwLock, watch};
use tracing::{debug, info, warn};

use rtime_core::clock::LeapIndicator;
use rtime_core::timestamp::NtpTimestamp;
use rtime_metrics::instruments;
use rtime_ntp::packet::{NTP_HEADER_SIZE, NTP_VERSION, NtpMode, NtpPacket};
use rtime_ntp::server::{ServerState, build_response, validate_request};

// ─── Rate limiter ──────────────────────────────────────────────────────────

/// Number of rate-limiter slots (power of two). Memory is fixed at
/// `RATE_LIMITER_SLOTS * size_of::<Slot>()` (~1 MiB) no matter how many
/// (possibly spoofed) sources send to us.
const RATE_LIMITER_SLOTS: usize = 1 << 16;

/// One token bucket, tagged with the hash of the client prefix that owns it.
#[derive(Clone, Copy, Default)]
struct Slot {
    tag: u64,
    tokens: f32,
    /// Milliseconds since the limiter was created (0 = never used).
    last_ms: u32,
}

/// Per-client token-bucket rate limiter in a fixed-size, keyed-hash table
/// (in the spirit of chrony's client log).
///
/// - Clients are keyed by IPv4 address or IPv6 /64, so one host cannot mint
///   unlimited keys from its prefix.
/// - The hash is keyed with a per-process random key, so an attacker cannot
///   aim spoofed sources at a victim's slot.
/// - A client whose slot is taken by someone else simply gets a fresh
///   bucket (eviction): the table can never fill up and lock new clients
///   out, which a spoofed-source flood could do to the previous
///   bounded-`HashMap` design. Real abusers still exhaust their bucket.
struct RateLimiter {
    slots: Box<[Slot]>,
    hasher: std::collections::hash_map::RandomState,
    max_rate: f32,
    burst: f32,
    epoch: Instant,
}

/// Result of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateDecision {
    Allow,
    /// Over the limit. `known` is true when the client already owned its
    /// slot, i.e. we have answered it before; only those get a KoD so the
    /// server cannot be used to reflect at spoofed addresses.
    Limit {
        known: bool,
    },
}

impl RateLimiter {
    fn new(max_rate: f64, burst: u32) -> Self {
        Self {
            slots: vec![Slot::default(); RATE_LIMITER_SLOTS].into_boxed_slice(),
            hasher: std::collections::hash_map::RandomState::new(),
            max_rate: max_rate as f32,
            burst: burst as f32,
            epoch: Instant::now(),
        }
    }

    /// The rate-limited identity of a client: the IPv4 address, or the /64
    /// of an IPv6 address (IPv4-mapped IPv6 is treated as IPv4).
    fn client_key(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => u128::from(u32::from(v4)),
                None => (u128::from(v6) >> 64 << 64) | 1,
            },
        }
    }

    fn check(&mut self, ip: IpAddr, now: Instant) -> RateDecision {
        use std::hash::BuildHasher;
        let hash = self.hasher.hash_one(Self::client_key(ip));
        let tag = hash | 1; // never 0, so an unused slot cannot match
        let now_ms = (now.saturating_duration_since(self.epoch).as_millis() as u32).max(1);
        let slot = &mut self.slots[(hash as usize) & (RATE_LIMITER_SLOTS - 1)];

        let known = slot.tag == tag && slot.last_ms != 0;
        if !known {
            *slot = Slot {
                tag,
                tokens: self.burst,
                last_ms: now_ms,
            };
        } else {
            let elapsed = now_ms.wrapping_sub(slot.last_ms) as f32 / 1000.0;
            slot.tokens = (slot.tokens + elapsed * self.max_rate).min(self.burst);
            slot.last_ms = now_ms;
        }

        if slot.tokens >= 1.0 {
            slot.tokens -= 1.0;
            RateDecision::Allow
        } else {
            RateDecision::Limit { known }
        }
    }
}

/// Build a Kiss-o'-Death (KoD) packet with the RATE code.
///
/// Per RFC 5905, a KoD packet has stratum 0 and the reference ID set to
/// an ASCII kiss code (here "RATE").
fn build_kod_rate_response(request: &NtpPacket, receive_ts: NtpTimestamp) -> NtpPacket {
    NtpPacket {
        leap_indicator: LeapIndicator::AlarmUnsynchronized,
        version: NTP_VERSION,
        mode: NtpMode::Server,
        stratum: 0,
        poll: request.poll,
        precision: -20,
        root_delay: 0,
        root_dispersion: 0,
        reference_id: u32::from_be_bytes(*b"RATE"),
        reference_ts: NtpTimestamp::ZERO,
        origin_ts: request.transmit_ts,
        receive_ts,
        transmit_ts: NtpTimestamp::now(),
    }
}

// ─── NTP server ────────────────────────────────────────────────────────────

/// Requested socket buffer sizes for the server socket.
const SERVER_RECV_BUFFER: usize = 2 * 1024 * 1024;
const SERVER_SEND_BUFFER: usize = 1024 * 1024;

/// Run the async NTP server task.
///
/// Binds a UDP socket on the given listen address and responds to incoming
/// NTP client requests. The server state (stratum, reference info, etc.) is
/// updated by the selection task as clock synchronization progresses.
///
/// Includes per-IP rate limiting: clients that exceed the configured rate
/// receive a KoD (Kiss-o'-Death) response with code "RATE".
///
/// `rate_limit` is the maximum requests per second per IP. `rate_burst` is
/// the token bucket burst size (max tokens accumulated).
///
/// Logs errors on bad packets but does not crash -- resilient to malformed input.
pub async fn run_ntp_server(
    listen_addr: SocketAddr,
    server_state: Arc<RwLock<ServerState>>,
    shutdown: watch::Receiver<bool>,
    metrics_enabled: bool,
    rate_limit: f64,
    rate_burst: u32,
) -> Result<()> {
    let socket = bind_server_socket(listen_addr)?;
    info!(
        "NTP server rate_limit={}/s, burst={}",
        rate_limit, rate_burst
    );
    serve(
        socket,
        server_state,
        shutdown,
        metrics_enabled,
        rate_limit,
        rate_burst,
    )
    .await
}

/// Bind the server socket with large buffers and kernel RX timestamps.
fn bind_server_socket(listen_addr: SocketAddr) -> Result<UdpSocket> {
    let (std_socket, granted_recv, granted_send) =
        rtime_net::udp::bind_udp(listen_addr, SERVER_RECV_BUFFER, SERVER_SEND_BUFFER)
            .with_context(|| format!("failed to bind NTP server socket on {listen_addr}"))?;
    let socket = UdpSocket::from_std(std_socket)
        .with_context(|| format!("failed to register NTP server socket on {listen_addr}"))?;
    // Kernel receive timestamps (T2): exclude wakeup and queueing latency.
    let kernel_ts = match rtime_net::udp::enable_rx_timestamps(&socket) {
        Ok(enabled) => enabled,
        Err(e) => {
            warn!(
                "Kernel receive timestamps unavailable ({}); using userspace timestamps",
                e
            );
            false
        }
    };
    info!(
        "NTP server listening on {} (rcvbuf={}, sndbuf={}, kernel_rx_timestamps={})",
        listen_addr, granted_recv, granted_send, kernel_ts
    );
    Ok(socket)
}

/// Serve NTP requests on an already-bound socket until shutdown.
async fn serve(
    socket: UdpSocket,
    server_state: Arc<RwLock<ServerState>>,
    mut shutdown: watch::Receiver<bool>,
    metrics_enabled: bool,
    rate_limit: f64,
    rate_burst: u32,
) -> Result<()> {
    let mut buf = [0u8; 512];
    let mut rate_limiter = RateLimiter::new(rate_limit, rate_burst);
    let mut consecutive_recv_errors: u32 = 0;

    loop {
        tokio::select! {
            recv_result = rtime_net::udp::recv_from_timestamped(&socket, &mut buf) => {
                match recv_result {
                    Ok(packet) => {
                        let len = packet.len;
                        let client_addr = packet.addr;
                        // Kernel arrival time when available, else taken
                        // right after the receive returned.
                        let receive_ts = packet.recv_time;

                        // Record incoming packet metric.
                        if metrics_enabled {
                            instruments::increment_ntp_packets_received();
                        }

                        // Per-client rate limiting.
                        if let RateDecision::Limit { known } =
                            rate_limiter.check(client_addr.ip(), Instant::now())
                        {
                            debug!("Rate-limiting client {}", client_addr);
                            if metrics_enabled {
                                instruments::increment_ntp_rate_limited();
                            }

                            // Only send KoD RATE to clients we have answered
                            // before. Silently drop packets from new sources
                            // so spoofed addresses cannot use us as a
                            // reflector.
                            if known
                                && len >= NTP_HEADER_SIZE
                                && let Ok(request) = NtpPacket::parse(&buf[..len])
                                && request.mode == NtpMode::Client
                            {
                                let kod = build_kod_rate_response(&request, receive_ts);
                                let _ = socket.send_to(&kod.serialize(), client_addr).await;
                            }
                            continue;
                        }

                        // Copy the state out so no lock is held across the send.
                        let state = *server_state.read().await;
                        match handle_request(
                            &socket,
                            &buf[..len],
                            client_addr,
                            receive_ts,
                            &state,
                        ).await {
                            Ok(()) => {
                                // Record outgoing packet metric.
                                if metrics_enabled {
                                    instruments::increment_ntp_packets_sent();
                                }
                            }
                            Err(e) => {
                                debug!("Dropped request from {}: {}", client_addr, e);
                                if metrics_enabled {
                                    instruments::increment_ntp_packets_dropped();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        // Transient socket errors must not crash the server,
                        // but a persistent one must not spin a core either.
                        consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                        if consecutive_recv_errors == 1 || consecutive_recv_errors.is_power_of_two() {
                            warn!("NTP server recv error ({} in a row): {}", consecutive_recv_errors, e);
                        }
                        if consecutive_recv_errors > 8 {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                        continue;
                    }
                }
                consecutive_recv_errors = 0;
            }
            result = shutdown.changed() => {
                if result.is_ok() && *shutdown.borrow() {
                    info!("NTP server shutting down");
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Why a request was dropped (cheap, allocation-free: junk packets are the
/// common case under attack).
#[derive(Debug)]
enum DropReason {
    TooShort,
    Unparseable,
    Invalid,
    Send(std::io::ErrorKind),
}

impl std::fmt::Display for DropReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => f.write_str("packet too short"),
            Self::Unparseable => f.write_str("unparseable packet"),
            Self::Invalid => f.write_str("invalid request"),
            Self::Send(kind) => write!(f, "send failed: {kind}"),
        }
    }
}

/// Handle a single incoming NTP request.
async fn handle_request(
    socket: &UdpSocket,
    data: &[u8],
    client_addr: SocketAddr,
    receive_ts: NtpTimestamp,
    state: &ServerState,
) -> Result<(), DropReason> {
    if data.len() < NTP_HEADER_SIZE {
        return Err(DropReason::TooShort);
    }
    let request = NtpPacket::parse(data).map_err(|_| DropReason::Unparseable)?;
    validate_request(&request).map_err(|_| DropReason::Invalid)?;

    // Take T3 as late as possible.
    let transmit_ts = NtpTimestamp::now();
    let response = build_response(&request, receive_ts, transmit_ts, state);
    socket
        .send_to(&response.serialize(), client_addr)
        .await
        .map_err(|e| DropReason::Send(e.kind()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(rl: &mut RateLimiter, ip: &str, now: Instant) -> bool {
        rl.check(ip.parse().unwrap(), now) == RateDecision::Allow
    }

    #[test]
    fn rate_limiter_allows_within_burst_then_limits() {
        let mut rl = RateLimiter::new(10.0, 3);
        let now = Instant::now();
        for _ in 0..3 {
            assert!(allow(&mut rl, "127.0.0.1", now));
        }
        assert_eq!(
            rl.check("127.0.0.1".parse().unwrap(), now),
            RateDecision::Limit { known: true }
        );
    }

    #[test]
    fn rate_limiter_refills() {
        let mut rl = RateLimiter::new(10.0, 1);
        let now = Instant::now();
        assert!(allow(&mut rl, "10.0.0.1", now));
        assert!(!allow(&mut rl, "10.0.0.1", now));
        assert!(allow(
            &mut rl,
            "10.0.0.1",
            now + std::time::Duration::from_millis(150)
        ));
    }

    #[test]
    fn rate_limiter_independent_ips() {
        let mut rl = RateLimiter::new(10.0, 2);
        let now = Instant::now();
        assert!(allow(&mut rl, "10.0.0.1", now));
        assert!(allow(&mut rl, "10.0.0.1", now));
        assert!(!allow(&mut rl, "10.0.0.1", now));
        assert!(allow(&mut rl, "10.0.0.2", now));
    }

    /// Regression: a spoofed-source flood larger than the table must never
    /// lock out a new legitimate client (the old design dropped every new IP
    /// once 100k entries existed).
    #[test]
    fn spoofed_flood_cannot_lock_out_new_clients() {
        let mut rl = RateLimiter::new(16.0, 32);
        let now = Instant::now();
        for i in 0..(RATE_LIMITER_SLOTS as u32 * 2) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            rl.check(ip, now);
        }
        assert!(allow(&mut rl, "192.0.2.77", now));
    }

    #[test]
    fn ipv6_is_limited_per_64() {
        let mut rl = RateLimiter::new(1.0, 2);
        let now = Instant::now();
        assert!(allow(&mut rl, "2001:db8:1:2::1", now));
        assert!(allow(&mut rl, "2001:db8:1:2::ffff", now));
        // Third address in the same /64 shares the bucket.
        assert!(!allow(&mut rl, "2001:db8:1:2:dead:beef::9", now));
        // A different /64 is independent.
        assert!(allow(&mut rl, "2001:db8:1:3::1", now));
    }

    #[test]
    fn first_packet_from_new_source_is_not_known() {
        let mut rl = RateLimiter::new(1.0, 0);
        let now = Instant::now();
        assert_eq!(
            rl.check("198.51.100.1".parse().unwrap(), now),
            RateDecision::Limit { known: false }
        );
    }

    use rtime_core::clock::LeapIndicator as Li;
    use std::time::Duration;

    struct Server {
        addr: SocketAddr,
        state: Arc<RwLock<ServerState>>,
        shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    async fn start(rate_limit: f64, burst: u32) -> Server {
        let socket = bind_server_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(RwLock::new(ServerState::default()));
        let (shutdown, rx) = watch::channel(false);
        let task = tokio::spawn(serve(
            socket,
            Arc::clone(&state),
            rx,
            false,
            rate_limit,
            burst,
        ));
        Server {
            addr,
            state,
            shutdown,
            task,
        }
    }

    async fn client(server: SocketAddr) -> UdpSocket {
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.connect(server).await.unwrap();
        c
    }

    async fn exchange(c: &UdpSocket, payload: &[u8]) -> Option<NtpPacket> {
        c.send(payload).await.unwrap();
        let mut buf = [0u8; 512];
        match tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await {
            Ok(Ok(n)) => Some(NtpPacket::parse(&buf[..n]).unwrap()),
            _ => None,
        }
    }

    fn request(cookie: u64) -> [u8; 48] {
        NtpPacket::new_client_request(NtpTimestamp::from_raw(cookie)).serialize()
    }

    #[tokio::test]
    async fn answers_with_current_state() {
        let srv = start(100.0, 100).await;
        let c = client(srv.addr).await;

        // Unsynchronized at start.
        let r = exchange(&c, &request(0x1234)).await.expect("reply");
        assert_eq!(r.mode, NtpMode::Server);
        assert_eq!(r.origin_ts, NtpTimestamp::from_raw(0x1234));
        assert_eq!(r.stratum, 16);
        assert_eq!(r.leap_indicator, Li::AlarmUnsynchronized);
        assert!(r.receive_ts <= r.transmit_ts);

        // The selection loop updates the state; the next reply reflects it.
        *srv.state.write().await = ServerState {
            stratum: 3,
            reference_id: 0x0a00_0001,
            reference_ts: NtpTimestamp::now(),
            root_delay: 0x100,
            root_dispersion: 0x100,
            leap_indicator: Li::NoWarning,
            precision: -20,
        };
        let r = exchange(&c, &request(0x5678)).await.expect("reply");
        assert_eq!(r.stratum, 3);
        assert_eq!(r.reference_id, 0x0a00_0001);
        assert_eq!(r.leap_indicator, Li::NoWarning);
        assert!(r.root_dispersion >= 0x100);

        let _ = srv.shutdown.send(true);
        srv.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn junk_and_non_client_packets_are_dropped_and_server_survives() {
        let srv = start(100.0, 100).await;
        let c = client(srv.addr).await;

        assert!(exchange(&c, &[0u8; 10]).await.is_none(), "short packet");
        assert!(exchange(&c, &[0xFFu8; 48]).await.is_none(), "garbage");
        let mut server_mode = NtpPacket::new_client_request(NtpTimestamp::from_raw(9));
        server_mode.mode = NtpMode::Server;
        assert!(
            exchange(&c, &server_mode.serialize()).await.is_none(),
            "mode 4"
        );

        assert!(exchange(&c, &request(42)).await.is_some(), "still serving");
        let _ = srv.shutdown.send(true);
        srv.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn over_limit_known_client_gets_kod_rate() {
        // Burst of 2, refill effectively never.
        let srv = start(0.001, 2).await;
        let c = client(srv.addr).await;
        assert_eq!(exchange(&c, &request(1)).await.unwrap().stratum, 16);
        assert_eq!(exchange(&c, &request(2)).await.unwrap().stratum, 16);
        let kod = exchange(&c, &request(3))
            .await
            .expect("KoD for a known client");
        assert_eq!(kod.stratum, 0);
        assert_eq!(kod.reference_id, u32::from_be_bytes(*b"RATE"));
        assert_eq!(kod.origin_ts, NtpTimestamp::from_raw(3));

        // A different client is unaffected.
        let other = UdpSocket::bind("127.0.0.2:0").await;
        if let Ok(other) = other {
            other.connect(srv.addr).await.unwrap();
            assert_eq!(exchange(&other, &request(4)).await.unwrap().stratum, 16);
        }
        let _ = srv.shutdown.send(true);
        srv.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn state_lock_is_not_held_while_serving() {
        let srv = start(100.0, 100).await;
        let c = client(srv.addr).await;
        for i in 0..20 {
            assert!(exchange(&c, &request(i + 1)).await.is_some());
            // A writer must always get the lock promptly between requests.
            let guard = tokio::time::timeout(Duration::from_millis(50), srv.state.write())
                .await
                .expect("writer starved");
            drop(guard);
        }
        let _ = srv.shutdown.send(true);
        srv.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bind_failure_is_an_error() {
        let held = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = held.local_addr().unwrap();
        assert!(bind_server_socket(addr).is_err());
    }

    #[test]
    fn kod_rate_response_fields() {
        let request = NtpPacket::new_client_request(NtpTimestamp::new(1000, 1));
        let receive_ts = NtpTimestamp::new(1000, 100);
        let kod = build_kod_rate_response(&request, receive_ts);

        assert_eq!(kod.stratum, 0);
        assert_eq!(kod.reference_id, u32::from_be_bytes(*b"RATE"));
        assert_eq!(kod.mode, NtpMode::Server);
        assert_eq!(kod.origin_ts, request.transmit_ts);
        assert_eq!(kod.receive_ts, receive_ts);
    }
}
