//! PTP client node that participates in IEEE 1588 as a slave-only device.
//!
//! Joins the PTP multicast group, listens for Announce/Sync/FollowUp messages,
//! sends DelayReq messages, and feeds SourceMeasurement into the shared selection
//! pipeline alongside NTP sources.
//!
//! The protocol logic lives in [`PtpSlave`], a socket-free state machine:
//! - the master is chosen with the BMCA over qualified foreign masters and
//!   re-evaluated on every Announce and expiry tick (failover, dead master);
//! - Sync / Follow_Up / Delay_Resp are only accepted from the current master,
//!   matched by sequence ID (and requesting port for Delay_Resp), so
//!   timestamps from different exchanges are never mixed;
//! - the grandmaster's PTP (TAI) timescale is converted to UTC with its
//!   advertised `currentUtcOffset`, and correction fields are applied;
//! - offsets are reported as reference minus local, like NTP sources.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rand::Rng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use rtime_core::clock::LeapIndicator;
use rtime_core::config::PtpConfig;
use rtime_core::source::{SourceId, SourceMeasurement};
use rtime_core::timestamp::{NtpDuration, NtpTimestamp, PtpTimestamp};
use rtime_net::multicast::{
    PTP_EVENT_PORT, PTP_GENERAL_PORT, PTP_PRIMARY_MULTICAST_V4, join_multicast,
    set_multicast_interface, set_multicast_loopback, set_multicast_ttl,
};
use rtime_ptp::announce::ForeignMasterTable;
use rtime_ptp::bmca::select_best_master;
use rtime_ptp::delay::{compute_e2e_corrected, correction_to_nanos};
use rtime_ptp::message::{
    AnnounceBody, MessageType, PortIdentity, PtpFlags, PtpHeader, PtpMessage,
};

use crate::measurement::StampedMeasurement;

/// Maximum PTP packet size we expect to receive.
const PTP_MAX_PACKET_SIZE: usize = 1500;

/// Number of jitter samples to keep for RMS calculation.
const JITTER_WINDOW: usize = 8;

/// Per-message-class budget of packets processed per second. Only packets
/// that pass the cheap header pre-filter (our domain, a type we consume and,
/// for Delay_Resp, addressed to us) count, so other nodes' traffic cannot
/// starve our own timing messages.
const PTP_MAX_PACKETS_PER_CLASS_PER_SEC: u32 = 128;

/// Default announce interval for the foreign master table (2^1 = 2 seconds).
const DEFAULT_ANNOUNCE_INTERVAL_SECS: f64 = 2.0;

/// Maximum number of foreign masters to track.
const MAX_FOREIGN_MASTERS: usize = 5;

/// Interval between DelayReq messages (seconds).
const DELAY_REQ_INTERVAL_SECS: u64 = 2;

/// How long a PTP measurement stays usable without a fresher one. A master
/// that stops answering stops voting after this.
const PTP_MEASUREMENT_TTL: Duration = Duration::from_secs(30);

/// A two-step Sync whose Follow_Up has not arrived within this time is
/// discarded.
const FOLLOW_UP_TIMEOUT: Duration = Duration::from_secs(2);

/// Offsets of fields in the raw PTP header / body used by the pre-filter.
const HDR_DOMAIN_OFFSET: usize = 4;
const HDR_SIZE: usize = 34;
const DELAY_RESP_REQUESTING_PORT_OFFSET: usize = HDR_SIZE + 10;

/// Generate a random clock identity using cryptographic RNG.
fn generate_clock_identity() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand::rng().fill_bytes(&mut id);
    // Mark as locally-administered by setting bit 1 of the first octet
    id[0] |= 0x02;
    id
}

/// Resolve the configured interface (an IPv4 literal or an interface name)
/// to the IPv4 address used for multicast membership. An unknown interface
/// is an error: silently joining on whatever interface the kernel picks is
/// wrong on multi-homed hosts.
fn resolve_interface_addr(interface: &str) -> Result<Ipv4Addr> {
    if let Ok(addr) = interface.parse::<Ipv4Addr>() {
        return Ok(addr);
    }
    match rtime_net::interface::interface_ipv4(interface) {
        Ok(Some(addr)) => Ok(addr),
        Ok(None) => bail!(
            "PTP interface '{}' not found or has no IPv4 address",
            interface
        ),
        Err(e) => bail!("failed to look up PTP interface '{}': {}", interface, e),
    }
}

fn fmt_port(p: &PortIdentity) -> String {
    let c = p.clock_identity;
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}-{}",
        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], p.port_number
    )
}

/// Message classes that consume a rate budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MessageClass {
    Sync,
    FollowUp,
    DelayResp,
    Announce,
}

impl MessageClass {
    fn index(self) -> usize {
        self as usize
    }
}

/// Cheap pre-filter on the raw datagram, before parsing or counting: only
/// our domain, only message types we consume, and only Delay_Resp messages
/// addressed to our port.
fn prefilter(data: &[u8], domain: u8, our_port: &PortIdentity) -> Option<MessageClass> {
    if data.len() < HDR_SIZE || data[HDR_DOMAIN_OFFSET] != domain {
        return None;
    }
    match data[0] & 0x0F {
        0x0 => Some(MessageClass::Sync),
        0x8 => Some(MessageClass::FollowUp),
        0xB => Some(MessageClass::Announce),
        0x9 => {
            let end = DELAY_RESP_REQUESTING_PORT_OFFSET + 10;
            let port = data.get(DELAY_RESP_REQUESTING_PORT_OFFSET..end)?;
            let ours = our_port.clock_identity;
            (port[..8] == ours && port[8..10] == our_port.port_number.to_be_bytes())
                .then_some(MessageClass::DelayResp)
        }
        _ => None,
    }
}

/// Per-class packet budgets, reset every second.
struct RateBudget {
    window_start: Instant,
    counts: [u32; 4],
}

impl RateBudget {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            counts: [0; 4],
        }
    }

    fn allow(&mut self, class: MessageClass, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.counts = [0; 4];
        }
        let c = &mut self.counts[class.index()];
        *c += 1;
        *c <= PTP_MAX_PACKETS_PER_CLASS_PER_SEC
    }
}

/// Time properties of the current master, from its Announce messages.
#[derive(Clone, Copy, Debug)]
struct MasterTimeProps {
    flags: PtpFlags,
    current_utc_offset: i16,
    clock_class: u8,
}

/// A two-step Sync waiting for its Follow_Up.
#[derive(Clone, Copy, Debug)]
struct PendingSync {
    sequence_id: u16,
    t2: PtpTimestamp,
    correction_ns: i64,
    at: Instant,
}

/// A complete (T1, T2) pair from the latest Sync exchange.
#[derive(Clone, Copy, Debug)]
struct SyncPair {
    t1: PtpTimestamp,
    t2: PtpTimestamp,
    /// Sync + Follow_Up correction fields (ns).
    correction_ns: i64,
    at: Instant,
}

/// The Delay_Req we are waiting for a response to.
#[derive(Clone, Copy, Debug)]
struct PendingDelayReq {
    sequence_id: u16,
    t3: PtpTimestamp,
}

/// Socket-free PTP slave state machine (see module docs).
struct PtpSlave {
    domain: u8,
    our_port: PortIdentity,
    foreign_masters: ForeignMasterTable,
    current_master: Option<PortIdentity>,
    master_props: Option<MasterTimeProps>,
    pending_sync: Option<PendingSync>,
    sync_pair: Option<SyncPair>,
    pending_delay_req: Option<PendingDelayReq>,
    delay_req_seq: u16,
    jitter_samples: VecDeque<f64>,
    last_offset_ms: Option<f64>,
    warned_no_utc_offset: bool,
}

impl PtpSlave {
    fn new(domain: u8, our_port: PortIdentity) -> Self {
        Self {
            domain,
            our_port,
            foreign_masters: ForeignMasterTable::new(
                DEFAULT_ANNOUNCE_INTERVAL_SECS,
                MAX_FOREIGN_MASTERS,
            ),
            current_master: None,
            master_props: None,
            pending_sync: None,
            sync_pair: None,
            pending_delay_req: None,
            delay_req_seq: 0,
            jitter_samples: VecDeque::new(),
            last_offset_ms: None,
            warned_no_utc_offset: false,
        }
    }

    fn is_from_master(&self, header: &PtpHeader) -> bool {
        self.current_master == Some(header.source_port_identity)
    }

    /// Forget all exchange state (master change).
    fn reset_exchange(&mut self) {
        self.pending_sync = None;
        self.sync_pair = None;
        self.pending_delay_req = None;
        self.jitter_samples.clear();
        self.last_offset_ms = None;
    }

    /// Run the BMCA over the qualified foreign masters and switch master if
    /// the best one changed (or the current one is gone).
    fn reselect_master(&mut self) {
        let qualified = self.foreign_masters.qualified_masters();
        let announces: Vec<AnnounceBody> = qualified.iter().map(|r| r.announce.clone()).collect();
        let best = select_best_master(&announces).map(|i| qualified[i].port_identity);
        if best == self.current_master {
            return;
        }
        match best {
            Some(master) => {
                let rec = self.foreign_masters.get(&master);
                info!(
                    "PTP selected master {} (GM priority1={:?} class={:?})",
                    fmt_port(&master),
                    rec.map(|r| r.announce.grandmaster_priority1),
                    rec.map(|r| r.announce.grandmaster_clock_quality.clock_class),
                );
            }
            None => {
                if let Some(old) = self.current_master {
                    warn!("PTP master {} lost; no qualified master", fmt_port(&old));
                }
            }
        }
        self.current_master = best;
        self.master_props = None;
        self.reset_exchange();
    }

    fn on_announce(&mut self, header: &PtpHeader, announce: AnnounceBody, now: Instant) {
        let source = header.source_port_identity;
        let clock_class = announce.grandmaster_clock_quality.clock_class;
        let utc_offset = announce.current_utc_offset;
        let qualified = self.foreign_masters.record_announce(source, announce, now);
        debug!(
            "PTP Announce from {}: qualified={}",
            fmt_port(&source),
            qualified
        );
        self.reselect_master();
        if self.current_master == Some(source) {
            self.master_props = Some(MasterTimeProps {
                flags: header.flags,
                current_utc_offset: utc_offset,
                clock_class,
            });
        }
    }

    fn on_expire(&mut self, now: Instant) {
        self.foreign_masters.expire_stale(now);
        if self
            .pending_sync
            .is_some_and(|p| now.saturating_duration_since(p.at) > FOLLOW_UP_TIMEOUT)
        {
            self.pending_sync = None;
        }
        self.reselect_master();
    }

    fn on_sync(
        &mut self,
        header: &PtpHeader,
        origin_timestamp: PtpTimestamp,
        t2: PtpTimestamp,
        now: Instant,
    ) {
        if !self.is_from_master(header) {
            return;
        }
        let correction_ns = correction_to_nanos(header.correction_field);
        if header.flags.has(PtpFlags::TWO_STEP) {
            // T1 arrives in the Follow_Up. Drop the previous pair so a
            // Delay_Resp landing in between cannot pair T1(n) with T2(n+1).
            self.sync_pair = None;
            self.pending_sync = Some(PendingSync {
                sequence_id: header.sequence_id,
                t2,
                correction_ns,
                at: now,
            });
        } else {
            self.pending_sync = None;
            self.sync_pair = Some(SyncPair {
                t1: origin_timestamp,
                t2,
                correction_ns,
                at: now,
            });
        }
    }

    fn on_follow_up(&mut self, header: &PtpHeader, precise_origin_timestamp: PtpTimestamp) {
        if !self.is_from_master(header) {
            return;
        }
        let Some(pending) = self.pending_sync else {
            return;
        };
        if pending.sequence_id != header.sequence_id {
            return;
        }
        self.pending_sync = None;
        self.sync_pair = Some(SyncPair {
            t1: precise_origin_timestamp,
            t2: pending.t2,
            correction_ns: pending.correction_ns + correction_to_nanos(header.correction_field),
            at: pending.at,
        });
    }

    /// Build the next Delay_Req if we have a master. `t3` is the departure
    /// time to record.
    fn next_delay_req(&mut self, t3: PtpTimestamp) -> Option<PtpMessage> {
        self.current_master?;
        let seq = self.delay_req_seq;
        self.delay_req_seq = seq.wrapping_add(1);
        self.pending_delay_req = Some(PendingDelayReq {
            sequence_id: seq,
            t3,
        });
        Some(PtpMessage::DelayReq {
            header: PtpHeader::new(MessageType::DelayReq, self.domain, self.our_port, seq),
            origin_timestamp: t3,
        })
    }

    /// Convert a master timestamp to UTC. Returns `None` when the master
    /// uses the PTP (TAI) timescale without a valid UTC offset.
    fn master_to_utc(&mut self, ts: PtpTimestamp) -> Option<PtpTimestamp> {
        let props = self.master_props?;
        if !props.flags.has(PtpFlags::PTP_TIMESCALE) {
            // ARB timescale: the master's time is used as-is.
            return Some(ts);
        }
        if !props.flags.has(PtpFlags::CURRENT_UTC_OFFSET_VALID) {
            if !self.warned_no_utc_offset {
                warn!(
                    "PTP master uses the TAI timescale without a valid UTC offset; \
                     ignoring its measurements until it announces one"
                );
                self.warned_no_utc_offset = true;
            }
            return None;
        }
        let offset = i64::from(props.current_utc_offset);
        let seconds = if offset >= 0 {
            ts.seconds.checked_sub(offset as u64)?
        } else {
            ts.seconds.checked_add(offset.unsigned_abs())?
        };
        Some(PtpTimestamp::new(seconds, ts.nanoseconds))
    }

    /// Handle a Delay_Resp; returns a measurement when an exchange completes.
    fn on_delay_resp(
        &mut self,
        header: &PtpHeader,
        receive_timestamp: PtpTimestamp,
        requesting_port: PortIdentity,
        now: Instant,
    ) -> Option<StampedMeasurement> {
        if requesting_port != self.our_port || !self.is_from_master(header) {
            return None;
        }
        let pending = self.pending_delay_req?;
        if pending.sequence_id != header.sequence_id {
            debug!(
                "PTP Delay_Resp seq {} does not match outstanding Delay_Req {}",
                header.sequence_id, pending.sequence_id
            );
            return None;
        }
        self.pending_delay_req = None;
        let pair = self.sync_pair?;
        let props = self.master_props?;
        let master = self.current_master?;

        let t1 = self.master_to_utc(pair.t1)?;
        let t4 = self.master_to_utc(receive_timestamp)?;
        let (slave_minus_master, delay) = compute_e2e_corrected(
            t1,
            pair.t2,
            pending.t3,
            t4,
            pair.correction_ns,
            correction_to_nanos(header.correction_field),
        );
        // Selection and the servo use reference minus local (positive: the
        // local clock is behind), the opposite of the PTP convention.
        let offset = NtpDuration::ZERO - slave_minus_master;

        let offset_ms = offset.to_millis_f64();
        debug!(
            "PTP E2E measurement: offset={:+.3}ms delay={:.3}ms",
            offset_ms,
            delay.to_millis_f64()
        );

        let jitter_ms = match self.last_offset_ms {
            Some(prev) => {
                let diff = offset_ms - prev;
                self.jitter_samples.push_back(diff * diff);
                if self.jitter_samples.len() > JITTER_WINDOW {
                    self.jitter_samples.pop_front();
                }
                (self.jitter_samples.iter().sum::<f64>() / self.jitter_samples.len() as f64).sqrt()
            }
            None => 0.0,
        };
        self.last_offset_ms = Some(offset_ms);

        let leap_indicator = if props.flags.has(PtpFlags::LEAP61) {
            LeapIndicator::LastMinute61Seconds
        } else if props.flags.has(PtpFlags::LEAP59) {
            LeapIndicator::LastMinute59Seconds
        } else {
            LeapIndicator::NoWarning
        };

        let measurement = SourceMeasurement {
            id: SourceId::Ptp {
                clock_identity: master.clock_identity,
                port_number: master.port_number,
            },
            offset,
            delay: delay.abs(),
            dispersion: NtpDuration::from_nanos(1_000),
            jitter: jitter_ms / 1000.0,
            stratum: stratum_for_clock_class(props.clock_class),
            leap_indicator,
            root_delay: delay.abs(),
            root_dispersion: NtpDuration::from_nanos(1_000),
            time: NtpTimestamp::now(),
        };
        // The exchange spans the Sync arrival to now; the step ledger uses
        // that window to discard a measurement a clock step landed inside.
        Some(StampedMeasurement {
            started_at: pair.at.min(now),
            finished_at: now,
            valid_for: Some(PTP_MEASUREMENT_TTL),
            measurement,
        })
    }
}

/// Map the grandmaster's clockClass to an NTP-style stratum for selection:
/// locked to a primary reference (6, 13) is stratum 1, holdover (7, 14)
/// stratum 2, anything else (degraded, free-running, default 248) stratum 3.
fn stratum_for_clock_class(clock_class: u8) -> u8 {
    match clock_class {
        6 | 13 => 1,
        7 | 14 => 2,
        _ => 3,
    }
}

/// Run the PTP client node (see module docs).
pub async fn run_ptp_node(
    config: Arc<PtpConfig>,
    measurement_tx: mpsc::Sender<StampedMeasurement>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let interface_addr = resolve_interface_addr(&config.interface)?;
    let our_port = PortIdentity {
        clock_identity: generate_clock_identity(),
        port_number: 1,
    };

    info!(
        "PTP node starting: domain={}, interface={} ({}), identity={}",
        config.domain,
        config.interface,
        interface_addr,
        fmt_port(&our_port),
    );

    // Bind the event socket (port 319) for Sync/DelayReq/DelayResp.
    let event_socket = UdpSocket::bind(SocketAddr::new(
        Ipv4Addr::UNSPECIFIED.into(),
        PTP_EVENT_PORT,
    ))
    .await
    .context("failed to bind PTP event socket (port 319)")?;

    // Bind the general socket (port 320) for Announce/FollowUp.
    let general_socket = UdpSocket::bind(SocketAddr::new(
        Ipv4Addr::UNSPECIFIED.into(),
        PTP_GENERAL_PORT,
    ))
    .await
    .context("failed to bind PTP general socket (port 320)")?;

    join_multicast(&event_socket, PTP_PRIMARY_MULTICAST_V4, interface_addr)
        .context("failed to join PTP multicast on event socket")?;
    join_multicast(&general_socket, PTP_PRIMARY_MULTICAST_V4, interface_addr)
        .context("failed to join PTP multicast on general socket")?;

    set_multicast_interface(&event_socket, interface_addr)
        .context("failed to set multicast interface on event socket")?;
    set_multicast_loopback(&event_socket, false)
        .context("failed to disable multicast loopback on event socket")?;
    set_multicast_ttl(&event_socket, 1).context("failed to set multicast TTL on event socket")?;
    // Kernel receive timestamps for Sync arrival (T2).
    if let Err(e) = rtime_net::udp::enable_rx_timestamps(&event_socket) {
        warn!(
            "PTP: kernel receive timestamps unavailable ({}); using userspace timestamps",
            e
        );
    }

    info!(
        "PTP node: joined multicast group {}",
        PTP_PRIMARY_MULTICAST_V4
    );

    let mut slave = PtpSlave::new(config.domain, our_port);
    let mut budget = RateBudget::new(Instant::now());

    let mut delay_req_interval =
        tokio::time::interval(Duration::from_secs(DELAY_REQ_INTERVAL_SECS));
    delay_req_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut expire_interval = tokio::time::interval(Duration::from_secs(2));
    expire_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut event_buf = [0u8; PTP_MAX_PACKET_SIZE];
    let mut general_buf = [0u8; PTP_MAX_PACKET_SIZE];

    loop {
        tokio::select! {
            result = rtime_net::udp::recv_from_timestamped(&event_socket, &mut event_buf) => {
                let now = Instant::now();
                match result {
                    Ok(packet) => {
                        let len = packet.len;
                        let recv_time = ntp_to_ptp(packet.recv_time);
                        let data = &event_buf[..len];
                        let Some(class) = prefilter(data, slave.domain, &slave.our_port) else {
                            continue;
                        };
                        if !budget.allow(class, now) {
                            continue;
                        }
                        match PtpMessage::parse(data) {
                            Ok(PtpMessage::Sync { header, origin_timestamp }) => {
                                slave.on_sync(&header, origin_timestamp, recv_time, now);
                            }
                            Ok(PtpMessage::DelayResp { header, receive_timestamp, requesting_port }) => {
                                if let Some(stamped) =
                                    slave.on_delay_resp(&header, receive_timestamp, requesting_port, now)
                                    && let Err(e) = measurement_tx.send(stamped).await
                                {
                                    warn!("Failed to send PTP measurement: {}", e);
                                }
                            }
                            Ok(_) => {}
                            Err(e) => debug!("PTP event message error: {}", e),
                        }
                    }
                    Err(e) => {
                        error!("PTP event socket recv error: {}", e);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }

            result = general_socket.recv_from(&mut general_buf) => {
                let now = Instant::now();
                match result {
                    Ok((len, _from)) => {
                        let data = &general_buf[..len];
                        let Some(class) = prefilter(data, slave.domain, &slave.our_port) else {
                            continue;
                        };
                        if !budget.allow(class, now) {
                            continue;
                        }
                        match PtpMessage::parse(data) {
                            Ok(PtpMessage::Announce { header, announce }) => {
                                if header.source_port_identity != slave.our_port {
                                    slave.on_announce(&header, announce, now);
                                }
                            }
                            Ok(PtpMessage::FollowUp { header, precise_origin_timestamp }) => {
                                slave.on_follow_up(&header, precise_origin_timestamp);
                            }
                            Ok(_) => {}
                            Err(e) => debug!("PTP general message error: {}", e),
                        }
                    }
                    Err(e) => {
                        error!("PTP general socket recv error: {}", e);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }

            _ = delay_req_interval.tick() => {
                let t3 = current_ptp_timestamp();
                if let Some(msg) = slave.next_delay_req(t3) {
                    let dest = SocketAddr::new(PTP_PRIMARY_MULTICAST_V4.into(), PTP_EVENT_PORT);
                    if let Err(e) = event_socket.send_to(&msg.serialize(), dest).await {
                        debug!("Failed to send DelayReq: {}", e);
                        slave.pending_delay_req = None;
                    }
                }
            }

            _ = expire_interval.tick() => {
                slave.on_expire(Instant::now());
            }

            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    info!("PTP node shutting down");
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Convert a (UTC) NTP timestamp to a PtpTimestamp on the same timescale.
fn ntp_to_ptp(ts: NtpTimestamp) -> PtpTimestamp {
    let d = ts
        .to_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    PtpTimestamp::new(d.as_secs(), d.subsec_nanos())
}

/// Get the current time as a PtpTimestamp (UTC, from the system clock).
fn current_ptp_timestamp() -> PtpTimestamp {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    PtpTimestamp::new(now.as_secs(), now.subsec_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtime_ptp::message::ClockQuality;

    const DOMAIN: u8 = 0;

    fn port(n: u8) -> PortIdentity {
        PortIdentity {
            clock_identity: [n; 8],
            port_number: 1,
        }
    }

    fn header(kind: MessageType, from: PortIdentity, seq: u16, flags: u16) -> PtpHeader {
        let mut h = PtpHeader::new(kind, DOMAIN, from, seq);
        h.flags = PtpFlags(flags);
        h
    }

    fn announce(priority1: u8, utc_offset: i16) -> AnnounceBody {
        AnnounceBody {
            origin_timestamp: PtpTimestamp::ZERO,
            current_utc_offset: utc_offset,
            grandmaster_priority1: priority1,
            grandmaster_clock_quality: ClockQuality {
                clock_class: 6,
                clock_accuracy: 0x21,
                offset_scaled_log_variance: 0x4e5d,
            },
            grandmaster_priority2: 128,
            grandmaster_identity: [priority1; 8],
            steps_removed: 0,
            time_source: 0x20,
        }
    }

    const TAI_FLAGS: u16 = PtpFlags::PTP_TIMESCALE | PtpFlags::CURRENT_UTC_OFFSET_VALID;

    /// Qualify `master` by feeding enough Announces.
    fn qualify(slave: &mut PtpSlave, master: PortIdentity, priority1: u8, now: Instant) {
        for i in 0..4 {
            slave.on_announce(
                &header(MessageType::Announce, master, i, TAI_FLAGS),
                announce(priority1, 37),
                now + Duration::from_millis(u64::from(i) * 100),
            );
        }
    }

    fn ts(secs: u64, nanos: u32) -> PtpTimestamp {
        PtpTimestamp::new(secs, nanos)
    }

    /// A grandmaster on TAI (UTC + 37 s), local clock 1 ms *behind* true UTC,
    /// 100 us path delay each way: the measurement must say +1 ms
    /// (reference minus local), not -1 ms and not ~37 s.
    #[test]
    fn offset_sign_and_tai_conversion() {
        let now = Instant::now();
        let gm = port(1);
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        qualify(&mut slave, gm, 128, now);
        assert_eq!(slave.current_master, Some(gm));

        let utc = 1_000_000u64;
        let tai = utc + 37;
        // Sync leaves the GM at TAI tai.0, arrives 100 us later; local clock
        // reads 1 ms behind UTC.
        slave.on_sync(
            &header(MessageType::Sync, gm, 1, TAI_FLAGS),
            ts(tai, 0),
            ts(utc - 1, 999_100_000),
            now,
        );
        let req = slave.next_delay_req(ts(utc, 499_000_000)).unwrap();
        let PtpMessage::DelayReq {
            header: req_hdr, ..
        } = req
        else {
            panic!("expected DelayReq")
        };
        // Delay_Req leaves at local utc.499 (true utc.500), arrives 100 us later.
        let m = slave
            .on_delay_resp(
                &header(MessageType::DelayResp, gm, req_hdr.sequence_id, TAI_FLAGS),
                ts(tai, 500_100_000),
                port(9),
                now,
            )
            .expect("measurement");
        let offset_us = m.measurement.offset.to_nanos() as f64 / 1000.0;
        assert!((offset_us - 1000.0).abs() < 1.0, "offset {offset_us} us");
        let delay_us = m.measurement.delay.to_nanos() as f64 / 1000.0;
        assert!((delay_us - 100.0).abs() < 1.0, "delay {delay_us} us");
        assert_eq!(m.measurement.stratum, 1);
        assert_eq!(m.valid_for, Some(PTP_MEASUREMENT_TTL));
    }

    #[test]
    fn delay_resp_must_match_sequence_and_master() {
        let now = Instant::now();
        let gm = port(1);
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        qualify(&mut slave, gm, 128, now);
        slave.on_sync(
            &header(MessageType::Sync, gm, 1, TAI_FLAGS),
            ts(100, 0),
            ts(63, 0),
            now,
        );
        let PtpMessage::DelayReq { header: req, .. } = slave.next_delay_req(ts(64, 0)).unwrap()
        else {
            panic!()
        };
        // Wrong sequence: ignored.
        let wrong_seq = header(
            MessageType::DelayResp,
            gm,
            req.sequence_id.wrapping_add(5),
            TAI_FLAGS,
        );
        assert!(
            slave
                .on_delay_resp(&wrong_seq, ts(101, 0), port(9), now)
                .is_none()
        );
        // Another master: ignored.
        let other = header(MessageType::DelayResp, port(2), req.sequence_id, TAI_FLAGS);
        assert!(
            slave
                .on_delay_resp(&other, ts(101, 0), port(9), now)
                .is_none()
        );
        // Addressed to someone else: ignored.
        let ours = header(MessageType::DelayResp, gm, req.sequence_id, TAI_FLAGS);
        assert!(
            slave
                .on_delay_resp(&ours, ts(101, 0), port(7), now)
                .is_none()
        );
        // The right one completes the exchange.
        assert!(
            slave
                .on_delay_resp(&ours, ts(101, 0), port(9), now)
                .is_some()
        );
    }

    #[test]
    fn two_step_does_not_pair_stale_t1() {
        let now = Instant::now();
        let gm = port(1);
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        qualify(&mut slave, gm, 128, now);
        let two_step = TAI_FLAGS | PtpFlags::TWO_STEP;

        // Cycle n completes.
        slave.on_sync(
            &header(MessageType::Sync, gm, 1, two_step),
            ts(0, 0),
            ts(63, 0),
            now,
        );
        slave.on_follow_up(&header(MessageType::FollowUp, gm, 1, two_step), ts(100, 0));
        assert!(slave.sync_pair.is_some());
        // Sync n+1 arrives; its Follow_Up has not yet.
        slave.on_sync(
            &header(MessageType::Sync, gm, 2, two_step),
            ts(0, 0),
            ts(64, 0),
            now,
        );
        assert!(
            slave.sync_pair.is_none(),
            "T1(n) must not pair with T2(n+1)"
        );
        // A Follow_Up with the wrong sequence or from another port is ignored.
        slave.on_follow_up(&header(MessageType::FollowUp, gm, 7, two_step), ts(101, 0));
        slave.on_follow_up(
            &header(MessageType::FollowUp, port(2), 2, two_step),
            ts(101, 0),
        );
        assert!(slave.sync_pair.is_none());
        slave.on_follow_up(&header(MessageType::FollowUp, gm, 2, two_step), ts(101, 0));
        let pair = slave.sync_pair.unwrap();
        assert_eq!(pair.t1, ts(101, 0));
        assert_eq!(pair.t2, ts(64, 0));
    }

    #[test]
    fn sync_before_master_is_ignored() {
        let now = Instant::now();
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        slave.on_sync(
            &header(MessageType::Sync, port(1), 1, 0),
            ts(1, 0),
            ts(1, 0),
            now,
        );
        assert!(slave.sync_pair.is_none());
        assert!(slave.next_delay_req(ts(1, 0)).is_none());
    }

    #[test]
    fn bmca_fails_over_and_drops_dead_master() {
        let now = Instant::now();
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        qualify(&mut slave, port(1), 128, now);
        assert_eq!(slave.current_master, Some(port(1)));
        // A better grandmaster (lower priority1) appears.
        qualify(&mut slave, port(2), 10, now);
        assert_eq!(slave.current_master, Some(port(2)));
        // Both go silent: after the qualification window everything expires.
        slave.on_expire(now + Duration::from_secs(60));
        assert_eq!(slave.current_master, None);
    }

    #[test]
    fn tai_without_valid_offset_is_not_used() {
        let now = Instant::now();
        let gm = port(1);
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        for i in 0..4 {
            slave.on_announce(
                &header(MessageType::Announce, gm, i, PtpFlags::PTP_TIMESCALE),
                announce(128, 37),
                now,
            );
        }
        slave.on_sync(
            &header(MessageType::Sync, gm, 1, 0),
            ts(100, 0),
            ts(63, 0),
            now,
        );
        let PtpMessage::DelayReq { header: req, .. } = slave.next_delay_req(ts(64, 0)).unwrap()
        else {
            panic!()
        };
        let resp = header(MessageType::DelayResp, gm, req.sequence_id, 0);
        assert!(
            slave
                .on_delay_resp(&resp, ts(101, 0), port(9), now)
                .is_none()
        );
    }

    #[test]
    fn leap_flags_map_to_leap_indicator() {
        let now = Instant::now();
        let gm = port(1);
        let mut slave = PtpSlave::new(DOMAIN, port(9));
        let flags = TAI_FLAGS | PtpFlags::LEAP61;
        for i in 0..4 {
            slave.on_announce(
                &header(MessageType::Announce, gm, i, flags),
                announce(128, 37),
                now,
            );
        }
        slave.on_sync(
            &header(MessageType::Sync, gm, 1, 0),
            ts(100, 0),
            ts(63, 0),
            now,
        );
        let PtpMessage::DelayReq { header: req, .. } = slave.next_delay_req(ts(64, 0)).unwrap()
        else {
            panic!()
        };
        let m = slave
            .on_delay_resp(
                &header(MessageType::DelayResp, gm, req.sequence_id, 0),
                ts(101, 0),
                port(9),
                now,
            )
            .unwrap();
        assert_eq!(
            m.measurement.leap_indicator,
            LeapIndicator::LastMinute61Seconds
        );
    }

    #[test]
    fn prefilter_drops_foreign_traffic() {
        let ours = port(9);
        let mut sync = vec![0u8; 44];
        sync[0] = 0x0;
        assert_eq!(prefilter(&sync, DOMAIN, &ours), Some(MessageClass::Sync));
        sync[HDR_DOMAIN_OFFSET] = 5;
        assert_eq!(prefilter(&sync, DOMAIN, &ours), None, "other domain");

        let mut delay_req = vec![0u8; 44];
        delay_req[0] = 0x1;
        assert_eq!(
            prefilter(&delay_req, DOMAIN, &ours),
            None,
            "others' Delay_Req"
        );

        let mut resp = vec![0u8; 54];
        resp[0] = 0x9;
        resp[DELAY_RESP_REQUESTING_PORT_OFFSET..DELAY_RESP_REQUESTING_PORT_OFFSET + 8]
            .copy_from_slice(&[7; 8]);
        assert_eq!(
            prefilter(&resp, DOMAIN, &ours),
            None,
            "Delay_Resp for another port"
        );
        resp[DELAY_RESP_REQUESTING_PORT_OFFSET..DELAY_RESP_REQUESTING_PORT_OFFSET + 8]
            .copy_from_slice(&[9; 8]);
        resp[DELAY_RESP_REQUESTING_PORT_OFFSET + 8..DELAY_RESP_REQUESTING_PORT_OFFSET + 10]
            .copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            prefilter(&resp, DOMAIN, &ours),
            Some(MessageClass::DelayResp)
        );
    }

    #[test]
    fn budgets_are_per_class() {
        let now = Instant::now();
        let mut b = RateBudget::new(now);
        for _ in 0..PTP_MAX_PACKETS_PER_CLASS_PER_SEC {
            assert!(b.allow(MessageClass::Announce, now));
        }
        assert!(!b.allow(MessageClass::Announce, now));
        // Announce flooding does not starve Sync.
        assert!(b.allow(MessageClass::Sync, now));
        // New window.
        assert!(b.allow(MessageClass::Announce, now + Duration::from_secs(1)));
    }

    #[test]
    fn interface_literal_and_unknown_name() {
        assert_eq!(
            resolve_interface_addr("192.0.2.5").unwrap(),
            Ipv4Addr::new(192, 0, 2, 5)
        );
        assert!(resolve_interface_addr("no-such-iface9").is_err());
    }
}
