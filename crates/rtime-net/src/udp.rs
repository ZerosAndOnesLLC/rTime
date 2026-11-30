use std::net::SocketAddr;

use rtime_core::timestamp::NtpTimestamp;
use tokio::net::UdpSocket;

/// Bind a non-blocking UDP socket with the requested kernel buffer sizes.
///
/// Larger receive buffers absorb bursts of synchronized client polls (the
/// FreeBSD default `net.inet.udp.recvspace` holds only a few hundred
/// packets). The kernel may clamp the request (`kern.ipc.maxsockbuf` /
/// `net.core.rmem_max`); the sizes actually granted are returned so callers
/// can log them. Buffer-size failures are not fatal.
pub fn bind_udp(
    addr: SocketAddr,
    recv_buffer: usize,
    send_buffer: usize,
) -> std::io::Result<(std::net::UdpSocket, usize, usize)> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_recv_buffer_size(recv_buffer);
    let _ = socket.set_send_buffer_size(send_buffer);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let granted_recv = socket.recv_buffer_size().unwrap_or(0);
    let granted_send = socket.send_buffer_size().unwrap_or(0);
    Ok((socket.into(), granted_recv, granted_send))
}

/// Timestamping mode currently active on the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampMode {
    /// Timestamps are taken in userspace via `NtpTimestamp::now()`.
    Userspace,
    /// Kernel software timestamps via `SO_TIMESTAMPNS` or `SO_TIMESTAMPING`.
    Software,
    /// Hardware timestamps via `SO_TIMESTAMPING` with `RAW_HARDWARE`.
    Hardware,
}

/// A UDP socket wrapper that captures timestamps on send/receive.
///
/// Supports three timestamping modes (best to worst accuracy):
/// 1. Hardware (SO_TIMESTAMPING with RAW_HARDWARE) -- requires NIC support
/// 2. Kernel software (SO_TIMESTAMPING or SO_TIMESTAMPNS)
/// 3. Userspace (NtpTimestamp::now() immediately after syscall)
pub struct TimestampedSocket {
    inner: UdpSocket,
    mode: TimestampMode,
}

/// A received UDP datagram: its length (the data is in the caller's
/// buffer), source address and receive timestamp.
#[derive(Debug, Clone, Copy)]
pub struct ReceivedPacket {
    pub len: usize,
    pub addr: SocketAddr,
    pub recv_time: NtpTimestamp,
    /// Whether `recv_time` came from the kernel (`true`) or was taken in
    /// userspace after the receive returned (`false`).
    pub kernel_timestamp: bool,
}

/// Enable kernel receive timestamps on a UDP socket: `SO_TIMESTAMPNS`
/// (nanoseconds) on Linux, `SO_TIMESTAMP` with `SO_TS_CLOCK=SO_TS_REALTIME`
/// (nanoseconds, falling back to microseconds) on FreeBSD. Returns `false`
/// on platforms without support.
///
/// Kernel timestamps are taken when the packet reaches the network stack,
/// so they exclude scheduler and socket-queue latency that a userspace
/// timestamp taken after `recv` includes.
pub fn enable_rx_timestamps<S: std::os::fd::AsFd>(socket: &S) -> std::io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        nix::sys::socket::setsockopt(socket, nix::sys::socket::sockopt::ReceiveTimestampns, &true)
            .map_err(std::io::Error::from)?;
        Ok(true)
    }
    #[cfg(target_os = "freebsd")]
    {
        use nix::sys::socket::{SocketTimestamp, setsockopt, sockopt};
        setsockopt(socket, sockopt::ReceiveTimestamp, &true).map_err(std::io::Error::from)?;
        // Nanosecond realtime stamps; if unavailable the microsecond default
        // (SCM_TIMESTAMP) is still delivered and understood.
        let _ = setsockopt(socket, sockopt::TsClock, &SocketTimestamp::SO_TS_REALTIME);
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
    {
        let _ = socket;
        Ok(false)
    }
}

/// Control-message buffer, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct CmsgBuf([u8; 128]);

fn unix_to_ntp(secs: i64, nanos: i64) -> Option<NtpTimestamp> {
    if secs < 0 || !(0..1_000_000_000).contains(&nanos) {
        return None;
    }
    let t = std::time::UNIX_EPOCH + std::time::Duration::new(secs as u64, nanos as u32);
    Some(NtpTimestamp::from_system_time(t))
}

/// One non-blocking `recvmsg`, extracting the kernel receive timestamp if
/// present.
fn recvmsg_once(
    fd: std::os::fd::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, Option<SocketAddr>, Option<NtpTimestamp>)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use std::io::IoSliceMut;

    let mut cmsg = CmsgBuf([0; 128]);
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut cmsg.0), MsgFlags::empty())
        .map_err(std::io::Error::from)?;

    let mut ts = None;
    if let Ok(cmsgs) = msg.cmsgs() {
        for c in cmsgs {
            ts = match c {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                ControlMessageOwned::ScmTimestampns(t) => unix_to_ntp(t.tv_sec(), t.tv_nsec()),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                ControlMessageOwned::ScmTimestampsns(t) => {
                    unix_to_ntp(t.system.tv_sec(), t.system.tv_nsec())
                }
                #[cfg(target_os = "freebsd")]
                ControlMessageOwned::ScmRealtime(t) => unix_to_ntp(t.tv_sec(), t.tv_nsec()),
                // `suseconds_t` is i64 on Linux/FreeBSD but i32 elsewhere.
                #[allow(clippy::useless_conversion)]
                ControlMessageOwned::ScmTimestamp(tv) => {
                    unix_to_ntp(tv.tv_sec(), i64::from(tv.tv_usec()) * 1000)
                }
                _ => continue,
            };
            if ts.is_some() {
                break;
            }
        }
    }

    let addr = msg.address.and_then(|a| {
        a.as_sockaddr_in()
            .map(|v4| SocketAddr::from((v4.ip(), v4.port())))
            .or_else(|| {
                a.as_sockaddr_in6()
                    .map(|v6| SocketAddr::from((v6.ip(), v6.port())))
            })
    });
    Ok((msg.bytes, addr, ts))
}

/// Receive one datagram on a tokio UDP socket with its kernel receive
/// timestamp (see [`enable_rx_timestamps`]). Falls back to a userspace
/// timestamp when the kernel supplied none. Works on connected sockets too
/// (the address is then the peer's).
pub async fn recv_from_timestamped(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<ReceivedPacket> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let (len, addr, ts) = socket
        .async_io(tokio::io::Interest::READABLE, || recvmsg_once(fd, buf))
        .await?;
    let addr = match addr {
        Some(a) => a,
        None => socket.peer_addr()?,
    };
    Ok(ReceivedPacket {
        len,
        addr,
        recv_time: ts.unwrap_or_else(NtpTimestamp::now),
        kernel_timestamp: ts.is_some(),
    })
}

impl TimestampedSocket {
    /// Bind to the given address (e.g. "0.0.0.0:123" or "127.0.0.1:0").
    pub async fn bind(addr: &str) -> Result<Self, std::io::Error> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self {
            inner: socket,
            mode: TimestampMode::Userspace,
        })
    }

    /// Wrap an already-bound tokio UdpSocket.
    pub fn from_socket(socket: UdpSocket) -> Self {
        Self {
            inner: socket,
            mode: TimestampMode::Userspace,
        }
    }

    /// Send data to the given address and return the transmit timestamp.
    ///
    /// The timestamp is taken as close to the actual send as possible.
    /// With software timestamping this is immediately after the syscall returns.
    pub async fn send_to(
        &self,
        buf: &[u8],
        addr: SocketAddr,
    ) -> Result<NtpTimestamp, std::io::Error> {
        self.inner.send_to(buf, addr).await?;
        let ts = NtpTimestamp::now();
        Ok(ts)
    }

    /// Receive data into the provided buffer.
    ///
    /// Returns a `ReceivedPacket` containing the data (truncated to actual
    /// received length), the sender's address, and the receive timestamp.
    /// The timestamp is taken as close to the actual receive as possible.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<ReceivedPacket, std::io::Error> {
        if self.mode == TimestampMode::Userspace {
            let (len, addr) = self.inner.recv_from(buf).await?;
            return Ok(ReceivedPacket {
                len,
                addr,
                recv_time: NtpTimestamp::now(),
                kernel_timestamp: false,
            });
        }
        recv_from_timestamped(&self.inner, buf).await
    }

    /// Get the local address this socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.inner.local_addr()
    }

    /// Get a reference to the inner tokio UdpSocket.
    pub fn inner(&self) -> &UdpSocket {
        &self.inner
    }

    /// Current timestamping mode.
    pub fn timestamp_mode(&self) -> TimestampMode {
        self.mode
    }

    /// Enable kernel software timestamps.
    ///
    /// On Linux, uses `SO_TIMESTAMPNS` for nanosecond-resolution software timestamps.
    /// On FreeBSD, uses `SO_TIMESTAMP` for microsecond-resolution timestamps.
    /// The kernel timestamps packets in the network stack, which is more accurate
    /// than userspace timestamps taken after the syscall returns.
    #[cfg(target_os = "linux")]
    pub fn enable_software_timestamps(&mut self) -> std::io::Result<()> {
        nix::sys::socket::setsockopt(
            &self.inner,
            nix::sys::socket::sockopt::ReceiveTimestampns,
            &true,
        )
        .map_err(std::io::Error::from)?;

        self.mode = TimestampMode::Software;
        Ok(())
    }

    /// Enable kernel software timestamps.
    ///
    /// On FreeBSD, uses `SO_TIMESTAMP` for microsecond-resolution timestamps from
    /// the kernel network stack.
    #[cfg(target_os = "freebsd")]
    pub fn enable_software_timestamps(&mut self) -> std::io::Result<()> {
        nix::sys::socket::setsockopt(
            &self.inner,
            nix::sys::socket::sockopt::ReceiveTimestamp,
            &true,
        )
        .map_err(std::io::Error::from)?;

        self.mode = TimestampMode::Software;
        Ok(())
    }

    /// Enable kernel software timestamps (unsupported platform fallback).
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    pub fn enable_software_timestamps(&mut self) -> std::io::Result<()> {
        // No kernel timestamping available; remain in userspace mode.
        Ok(())
    }

    /// Enable hardware timestamps via `SO_TIMESTAMPING` (Linux).
    ///
    /// Attempts to enable hardware timestamping using `SOF_TIMESTAMPING_TX_HARDWARE`,
    /// `SOF_TIMESTAMPING_RX_HARDWARE`, and `SOF_TIMESTAMPING_RAW_HARDWARE`. If hardware
    /// timestamping is not supported by the NIC, falls back to software timestamping
    /// via `SO_TIMESTAMPING` with the software flags.
    ///
    /// Returns `Ok(true)` if hardware timestamping is active, `Ok(false)` if it
    /// fell back to software timestamping.
    #[cfg(target_os = "linux")]
    pub fn enable_hardware_timestamps(&mut self) -> std::io::Result<bool> {
        use nix::sys::socket::{TimestampingFlag, setsockopt, sockopt};

        // Try hardware first.
        let hw_flags = TimestampingFlag::SOF_TIMESTAMPING_TX_HARDWARE
            | TimestampingFlag::SOF_TIMESTAMPING_RX_HARDWARE
            | TimestampingFlag::SOF_TIMESTAMPING_RAW_HARDWARE;

        if setsockopt(&self.inner, sockopt::Timestamping, &hw_flags).is_ok() {
            self.mode = TimestampMode::Hardware;
            return Ok(true);
        }

        // Hardware not available -- fall back to software via SO_TIMESTAMPING.
        let sw_flags = TimestampingFlag::SOF_TIMESTAMPING_TX_SOFTWARE
            | TimestampingFlag::SOF_TIMESTAMPING_RX_SOFTWARE
            | TimestampingFlag::SOF_TIMESTAMPING_SOFTWARE;

        setsockopt(&self.inner, sockopt::Timestamping, &sw_flags).map_err(std::io::Error::from)?;

        self.mode = TimestampMode::Software;
        Ok(false)
    }

    /// Enable hardware timestamps (FreeBSD).
    ///
    /// Hardware timestamping is not available through the FreeBSD socket API.
    /// Returns `Ok(false)` to indicate software-only timestamps are active.
    #[cfg(target_os = "freebsd")]
    pub fn enable_hardware_timestamps(&mut self) -> std::io::Result<bool> {
        // FreeBSD does not expose hardware timestamping through setsockopt.
        // Fall back to software timestamps.
        self.enable_software_timestamps()?;
        Ok(false)
    }

    /// Enable hardware timestamps (unsupported platform fallback).
    ///
    /// Returns `Ok(false)` since hardware timestamping is not available.
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    pub fn enable_hardware_timestamps(&mut self) -> std::io::Result<bool> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[tokio::test]
    async fn kernel_rx_timestamps_are_delivered() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(enable_rx_timestamps(&receiver).unwrap());
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Linux turns on arrival stamping through a static key flipped by
        // deferred work when the first socket enables it; packets in the
        // first moments can still be stamped at dequeue. Long-lived daemon
        // sockets are unaffected; give the key time to settle here.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let before = NtpTimestamp::now();
        sender
            .send_to(&[7u8; 48], receiver.local_addr().unwrap())
            .await
            .unwrap();
        // Let the packet sit in the queue: a kernel timestamp is taken on
        // arrival, so it must stay close to `before`, not to the recv call.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut buf = [0u8; 128];
        let pkt = recv_from_timestamped(&receiver, &mut buf).await.unwrap();
        let after = NtpTimestamp::now();

        assert_eq!(pkt.len, 48);
        assert_eq!(pkt.addr, sender.local_addr().unwrap());
        assert!(pkt.kernel_timestamp, "kernel timestamp expected");
        assert!(pkt.recv_time >= before && pkt.recv_time <= after);
        let queued = rtime_core::timestamp::NtpDuration::between(pkt.recv_time, after);
        assert!(
            queued.to_millis_f64() > 30.0,
            "timestamp should reflect arrival, not dequeue ({} ms)",
            queued.to_millis_f64()
        );
    }

    #[tokio::test]
    async fn connected_socket_recv_timestamped() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        let _ = enable_rx_timestamps(&b);
        a.send_to(b"hi", b.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 16];
        let pkt = recv_from_timestamped(&b, &mut buf).await.unwrap();
        assert_eq!(&buf[..pkt.len], b"hi");
        assert_eq!(pkt.addr, a.local_addr().unwrap());
    }

    #[tokio::test]
    async fn bind_ephemeral_port() {
        let sock = TimestampedSocket::bind("127.0.0.1:0")
            .await
            .expect("bind should succeed");
        let addr = sock.local_addr().expect("local_addr should succeed");
        assert!(addr.port() > 0, "should have been assigned a port");
        assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn send_recv_loopback() {
        // Bind two sockets on loopback with ephemeral ports
        let sender = TimestampedSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sender");
        let receiver = TimestampedSocket::bind("127.0.0.1:0")
            .await
            .expect("bind receiver");

        let receiver_addr = receiver.local_addr().expect("receiver local_addr");
        let payload = b"NTP test packet data";

        // Send from sender to receiver
        let send_ts = sender
            .send_to(payload, receiver_addr)
            .await
            .expect("send_to");

        // Receive on the receiver side
        let mut buf = [0u8; 1024];
        let received = receiver.recv_from(&mut buf).await.expect("recv_from");

        assert_eq!(&buf[..received.len], payload);
        assert_eq!(received.addr, sender.local_addr().expect("sender addr"));

        // Timestamps should be non-zero and in reasonable order
        assert_ne!(send_ts, NtpTimestamp::ZERO);
        assert_ne!(received.recv_time, NtpTimestamp::ZERO);
        // recv_time should be >= send_ts (on same machine, software timestamps)
        assert!(
            received.recv_time.raw() >= send_ts.raw(),
            "recv_time ({:?}) should be >= send_ts ({:?})",
            received.recv_time,
            send_ts
        );
    }

    #[tokio::test]
    async fn from_socket_works() {
        let raw = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind raw socket");
        let addr = raw.local_addr().expect("raw local_addr");

        let wrapped = TimestampedSocket::from_socket(raw);
        assert_eq!(wrapped.local_addr().expect("wrapped local_addr"), addr);
    }

    #[tokio::test]
    async fn multiple_packets_loopback() {
        let sender = TimestampedSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sender");
        let receiver = TimestampedSocket::bind("127.0.0.1:0")
            .await
            .expect("bind receiver");

        let receiver_addr = receiver.local_addr().expect("receiver addr");

        // Send multiple packets and verify all arrive
        for i in 0u8..5 {
            let payload = [i; 48]; // NTP-sized packet
            sender.send_to(&payload, receiver_addr).await.expect("send");

            let mut buf = [0u8; 1024];
            let pkt = receiver.recv_from(&mut buf).await.expect("recv");
            assert_eq!(pkt.len, 48);
            assert_eq!(buf[0], i);
        }
    }
}
