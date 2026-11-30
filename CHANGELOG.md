# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.17.0]

Production-hardening release (PR #107, issues #78-#106). Daemon
configuration files from 0.16 keep working; see *Behaviour changes* first.

### Behaviour changes

- With two or more configured sources, the first clock correction waits
  until `clock.min_sources` (default 2) sources agree, or
  `clock.initial_sync_wait_secs` (default 60) has passed.
- The server advertises stratum 16 / LI=3 and `/ready` returns 503 once all
  sources are lost (holdover), instead of claiming synchronization forever.
- The advertised reference ID is the upstream's IPv4 address (RFC 5905).
- `nts = true` / `[ntp.nts] enabled = true` log an error at every start
  (NTS was never active in the daemon).
- An unknown PTP interface name is an error; PTP offsets now have the
  correct sign and TAI is converted to UTC.
- The systemd unit is `Type=exec` with `RuntimeDirectory=rtime`.

### Breaking (library API)

- rtime-core: `ClockConfig` gains `min_sources` and
  `initial_sync_wait_secs` (struct literals must set them or use
  `..Default::default()`); `select_sources` excludes unfit sources.
- rtime-ntp: `ClientError` gains `Unsynchronized` and `BogusHeader`;
  `PollInterval::with_bounds` clamps to `1..=17`.
- rtime-nts: `RecordType` gains `Unknown(u16)`, is no longer
  `#[repr(u16)]` (use `to_u16()`), and `from_u16` is infallible.
- rtime-net: `ReceivedPacket` carries `len` and `kernel_timestamp` instead
  of a `data: Vec<u8>` copy.

### Fixed

- **NTP client could lose a source for good after one late reply.** Each
  poll read exactly one datagram, so a reply arriving after the 5 s timeout
  was read (and rejected) by the next poll, putting every later poll one
  reply behind. The client socket is now connected to the server, stale
  datagrams are drained before each request, and mismatched replies are
  discarded while waiting until the deadline.
- The request cookie is now a random 64-bit value instead of the local clock
  (unpredictable to off-path attackers, no clock leak per RFC 9109).
- **IPv6 / dual-stack sources.** The client socket matches the address
  family of the server, every resolved address is tried in turn, and bare
  (`2001:db8::1`) and bracketed (`[2001:db8::1]:123`) IPv6 literals parse.
- **DNS failures no longer abort the daemon.** Sources are resolved
  asynchronously inside each client task with backoff (5 s to 5 min),
  re-resolved after repeated failures and every 6 h.
- **Polling now backs off and honours Kiss-o'-Death.** Failed attempts count
  toward the initial burst, failures back off exponentially to `max_poll`,
  KoD RATE lengthens the poll interval (at least 64 s), and KoD DENY/RSTR
  suspends polling of that server for 6 h. The poll interval adapts between
  `min_poll` and `max_poll` (previously `max_poll` was ignored).
- Per-source jitter is reported in seconds, consistent with selection.
- **Unsynchronized or insane upstreams no longer vote.** Replies with
  LI=3, stratum 16, a zero or future reference time, or root distance of
  16 s or more are rejected (RFC 5905 §8), and selection excludes sources
  with root distance above 1.5 s (MAXDIST). Previously such a source could
  be elected system peer, after which the daemon silently stopped
  disciplining.
- Root delay / dispersion arithmetic saturates instead of wrapping, so a
  hostile upstream cannot make a bad chain advertise as near-perfect.
- **Holdover.** The selection loop re-evaluates every 16 s. When every
  source has gone silent (or no system peer is found for 15 min) the server
  advertises stratum 16 / LI=3, `/ready` goes false and the management API
  reports unsynchronized, instead of claiming to be synchronized forever.
  The advertised root dispersion now grows at 15 PPM between updates.
- **The first clock correction waits for agreeing sources.** New
  `clock.min_sources` (default 2, capped at the configured source count)
  and `clock.initial_sync_wait_secs` (default 60): the initial, possibly
  unbounded, step is no longer decided by whichever single server answers
  first.
- **Clock filter.** Each source keeps an RFC 5905 eight-sample filter and
  forwards the minimum-distance sample, suppressing popcorn spikes. The
  sample dispersion is now its own error budget instead of double-counting
  root dispersion.
- The advertised reference ID is the upstream's IPv4 address (RFC 5905
  §7.3) so downstream servers can detect timing loops.
- Per-measurement / per-selection log lines moved to `debug`; `info` now
  logs only synchronization changes.

- **systemd unit restarted the daemon every ~90 s.** It declared
  `Type=notify` but rtime never sends `READY=1`; it now uses `Type=exec`.
  The unit also gains `RuntimeDirectory=rtime` (the singleton lock now
  honours `$RUNTIME_DIRECTORY`, which was not writable before), more
  sandboxing directives, and `DeviceAllow=` guidance for PHC/PPS.
- **Graceful shutdown.** SIGTERM is handled (previously only SIGINT, so
  `docker stop` waited 10 s and was SIGKILLed) and tasks are stopped in
  order instead of dropping the daemon future. SIGHUP no longer kills the
  daemon; it is logged and ignored.
- **Core task supervision.** If the clock discipline or NTP server task
  dies, the daemon exits with an error so the supervisor restarts it,
  instead of running without a server or without discipline. An NTP server
  bind failure (address not yet assigned at boot, port in use) is retried
  with backoff.
- **Docker image.** The health check could never pass (`|| exit 1` after an
  exec-form command); it now uses the new `--healthcheck` liveness mode.
  The image builds with `--locked`, ships a default config listening on
  `0.0.0.0:123`, no longer exposes the unimplemented NTS-KE port, and no
  longer fails to exec without `--cap-add SYS_TIME` (file caps are
  permitted-only and raised at startup).
- `rtime --server ...` exits non-zero when no query succeeded, uses a
  connected socket and a random cookie, and accepts IPv6 literals.

- **PTP offsets had the wrong sign.** PTP measurements were reported as
  slave minus master while the servo expects reference minus local, so a
  PTP source pushed the clock further away. They are now negated (with a
  regression test through the full exchange).
- **PTP ignored the TAI timescale.** Grandmaster timestamps on the PTP
  timescale are converted to UTC using the announced `currentUtcOffset`
  (about a 37 s error before); a TAI master without a valid offset is not
  used. LEAP61/LEAP59 map to the leap indicator, and correction fields
  (transparent clock residence time) are applied.
- **PTP master selection.** The BMCA now runs on every Announce and expiry
  tick, so the node fails over to a better or surviving grandmaster and
  drops a dead one, instead of keeping the first master forever. PTP
  measurements expire after 30 s instead of voting forever.
- **PTP message pairing.** Sync / Follow_Up / Delay_Resp are only accepted
  from the current master; Follow_Up and Delay_Resp must match the
  outstanding sequence ID (and our port), and a two-step Sync clears the
  previous T1 so timestamps from different exchanges are never mixed.
- **PTP rate limiting.** Packets are pre-filtered on the raw header (domain,
  message type, Delay_Resp addressee) before counting, with separate
  budgets per message class, so other nodes' traffic no longer starves our
  own Sync/Follow_Up/Delay_Resp.
- **PTP interface names are resolved** (`getifaddrs`); an unknown interface
  is now an error instead of silently joining multicast on 0.0.0.0.

- **Rate limiter could lock out every new client.** The per-IP table was
  capped at 100k entries and refused any unseen IP once full; ~170 pps of
  spoofed sources kept it full indefinitely. It is now a fixed-size (1 MiB)
  keyed-hash table with eviction: memory is bounded, the table can never
  "fill", and spoofed floods cannot deny service to new clients. IPv6
  clients are limited per /64. KoD RATE is still only sent to clients we
  have answered before (no reflection).
- The NTP server socket requests 2 MiB receive / 1 MiB send buffers (the
  granted sizes are logged), so bursts of synchronized client polls are not
  dropped by the kernel (FreeBSD's default holds only a few hundred).
- The server no longer holds the state lock across `send_to().await`, no
  longer allocates an error per dropped junk packet, backs off on
  persistent receive errors instead of spinning, and the hot-path packet
  counters use cached metric handles.

- **Kernel receive timestamps.** The NTP server (T2), NTP client (T4) and
  PTP event socket (Sync T2) now use kernel arrival timestamps
  (`SO_TIMESTAMPNS` on Linux, `SO_TIMESTAMP` + `SO_TS_REALTIME` on FreeBSD)
  read via `recvmsg`, instead of timestamps taken in userspace after the
  task woke up, which included scheduler and socket-queue latency (tens of
  microseconds idle, milliseconds under load). Userspace timestamps remain
  the fallback. `TimestampedSocket` now actually returns kernel timestamps
  in software mode.
- `metrics-exporter-prometheus` is built without default features: the
  unused push-gateway client and HTTP listener (and with them `hyper-rustls`,
  `rustls` and `aws-lc-sys`) are gone from the dependency tree. This also
  makes the workspace cross-check cleanly for FreeBSD.
- FreeBSD-only clippy warnings fixed (`cargo clippy --target
  x86_64-unknown-freebsd` is clean).

- **Leap seconds.** The advertised leap indicator is now the strict
  majority of the truechimers (previously the system peer alone), and when
  disciplining, the kernel leap second (STA_INS / STA_DEL via adjtimex /
  ntp_adjtime) is armed on the last day of the month, so the local clock
  inserts the second instead of being stepped 1 s afterwards.
- `general.log_level` is honoured (it was parsed but unused). Precedence:
  `RUST_LOG`, then `--log-level`, then the config file.
- Unknown config keys are logged as warnings with their full path; settings
  accepted but not implemented (`clock.interface` other than `system`, PTP
  `udp-ipv6` transport or `p2p` delay mechanism) are logged as errors.
- rtime-refclock: the NMEA parser rejects non-ASCII input (a multi-byte
  character could panic a byte-offset slice) and out-of-range times and
  dates.

### Security

- **NTS was advertised but never used by the daemon.** `nts = true` on a
  source (set in the old sample `rtime.toml`) silently ran plain,
  unauthenticated NTPv4, and `[ntp.nts] enabled = true` started no NTS-KE
  listener. Both now log an error at startup on every start; the sample
  config and README no longer claim NTS support. The options are still
  accepted so existing configs keep starting.
- rtime-nts AEAD now uses the RFC 8915 §5.6 / RFC 5297 layout (associated
  data, then the nonce as the final S2V component), matching the standard
  `AEAD_AES_SIV_CMAC_256` interface used by other NTS implementations.
  Previously nonce and AAD were concatenated into one component, which
  would not interoperate.
- rtime-nts NTS-KE parsing follows RFC 8915 §4: unknown non-critical
  records are ignored and unknown critical ones abort; the server must
  select exactly one AEAD algorithm (new `ParsedKeResponse::ensure_offered`
  checks it was one the client offered); a malformed Error record is fatal
  instead of silently skipped.
- Decrypted cookie plaintext (session keys) and rotated-out master keys are
  zeroized.

### Tests

- The daemon's async loops are now tested end to end: the selection loop
  (initial-sync gate, holdover on expiry and on lost majority, unfit
  sources, leap vote, step ledger), the NTP client loop against a scripted
  loopback server (burst, adaptive poll, back-off to `max_poll`, KoD RATE
  and DENY, address rotation, prompt shutdown), the discipline loop with
  `MockClock` (step + ledger, stale ledger, slew, read-only, panic exit,
  leap arming), the NTP server loop over loopback (state, junk, KoD RATE,
  lock not held, bind failure), the management API (auth) and metrics
  endpoints, and every `validate()` rejection branch.
- `MockClock` records steps and the armed leap second;
  `MetricsExporter::with_handle` / `router` allow serving without a global
  recorder.

### Added

- rtime-net: `udp::bind_udp` (UDP bind with kernel buffer sizes).
- rtime-ptp: `delay::compute_e2e_corrected` and `correction_to_nanos`.
- rtime-net: `interface::interface_ipv4`.

### Changed (rtime-net)

- `ReceivedPacket` no longer copies the datagram into a `Vec`: it carries
  `len` (data stays in the caller's buffer) and `kernel_timestamp`.
- New `udp::enable_rx_timestamps` and `udp::recv_from_timestamped`.

### Changed (rtime-nts)

- `RecordType` gains `Unknown(u16)` and is no longer `#[repr(u16)]`; use
  `to_u16()`. `RecordType::from_u16` is infallible.

### Changed (rtime-core)

- `Clock` gains `set_leap` (default: `NotSupported`); `UnixClock`
  implements it on Linux and FreeBSD.

- `RtimeConfig::warnings()` reports accepted-but-ineffective settings.

- `select_sources` excludes unfit sources (reported as falsetickers); new
  `selection::is_fit` and `MAX_ROOT_DISTANCE_SECS`.
- `NtpDuration::to_ntp_short` saturates at `u32::MAX`.
- `ClockConfig` gains `min_sources` and `initial_sync_wait_secs`.

### Changed (rtime-ntp)

- `ClientError` gains `Unsynchronized` and `BogusHeader`; `process_response`
  applies the RFC 5905 header sanity checks.
- `ServerState` is `Copy`, defaults to MAXDISP root dispersion, and
  `build_response` ages root dispersion via `aged_root_dispersion`.

- `PollInterval::with_bounds` clamps exponents to `1..=17` (was `4..=17`);
  new `set_exponent`, `min_exponent` and `max_exponent`.

## [0.16.0]

### Breaking (rtime-core)

- `ServoConfig` gains a public `time_constant_secs` field (default 64), so
  struct-literal construction must set it (or use `..Default::default()`).
- The second argument of `PiServo::sample()` is now the time since the
  previous sample, not the configured poll interval.

### Fixed

- **Clock stepped back and forth by ~128 ms every few minutes (#73).** The
  servo's FLL gains were dimensionally wrong and its integral had no
  anti-windup, so it wound up to millions of PPM, pinned the kernel
  frequency at +/-500 PPM and walked the clock into the step threshold
  (~135 steps per 12 h). Each step also threw the frequency estimate away.
  The PI loop now uses time-constant gains integrated over the real interval
  between samples, bounds the integral by `max_frequency`, and keeps the
  frequency estimate across steps.

## [0.15.2]

### Fixed

- **Stack overwrite in the NIC timestamping probe (Linux).**
  `TimestampCapabilities::query` passed a 24-byte hand-rolled `ifreq` to the
  `SIOCETHTOOL` ioctl, but the kernel copies a full `struct ifreq` (40 bytes on
  x86_64) in and back out, reading and rewriting 16 bytes of adjacent stack.
  It now uses `libc::ifreq`.

### Changed

- `unsafe` reduced from 12 blocks to 6, all confined to two audited FFI
  modules (`rtime-clock::adjtime`, `rtime-net::interface`):
  - multicast interface selection uses `socket2`'s `set_multicast_if_v4`;
  - the singleton lock uses nix's safe `fcntl(F_SETLK)`;
  - the ethtool probe's temporary socket is an `OwnedFd` (closed on every
    path) and FreeBSD interface lookup uses `nix::net::if_::if_nametoindex`.
- `#![forbid(unsafe_code)]` on `rtimed`, `rtime-core`, `rtime-ntp`,
  `rtime-nts`, `rtime-ptp`, `rtime-metrics` and `rtime-refclock`;
  `#![deny(unsafe_code)]` on `rtime-clock` and `rtime-net`, with the FFI
  module explicitly allowed.
- Updated all dependencies to the latest stable versions (toml 1.2.1,
  rustls-webpki 0.103.17, aes 0.9.4, mio 1.2.5, among others).
- Removed unused dependencies: `rtime-nts` no longer depends on `rustls`,
  `rustls-pki-types`, `tokio` or `rtime-core`; `rtime-ntp` drops `rand`;
  `rtime-refclock` drops `tokio`, `libc` and `tracing`, and only pulls in
  `rtime-core` when the `gps` or `pps` feature is enabled; `rtime-metrics`
  drops `rtime-core`. `rtimed` uses `rtime-nts` only as a dev-dependency.
- Dropped the redundant `homepage` manifest field (same as `repository`).
- Docker image: builder `rust:1.100-trixie` (was `rust:1.86-bookworm`, below
  MSRV), runtime `debian:trixie-slim`.
- CI: `cargo-deny` security checks (advisories, licenses, bans, sources) on
  every PR and daily.

## [0.15.1]

### Changed

- **MSRV raised from 1.88 to 1.89.** `aes` 0.9.3 (used by `aes-siv` for NTS)
  now requires rustc 1.89.
- Updated all dependencies to the latest semver-compatible stable versions
  (rustls 0.23.45, clap 4.6.7, hyper 1.11.1, h2 0.4.19, thiserror 2.0.21,
  toml 1.1.6, rand 0.10.3, among others). No API or wire-format changes.
- `rtime-nts`: NTS-KE protocol/AEAD ID parsing uses `as_chunks` instead of
  `chunks_exact` (no behaviour change).

## [0.15.0]

### Fixed

- **Clock steps no longer snowball.** Source selection re-ran over the cached
  latest measurement from every source, including measurements taken *before*
  the servo's most recent step. Each stale entry re-elected the old offset and
  the servo stepped again, so with three sources every correction was applied
  ~3× and the error doubled each round (130 ms → −252 ms → 513 ms → … → 18 min)
  until it exceeded the panic threshold and the clock was stranded. The
  discipline task now records every step in a `StepLedger` (`rtime_core::steps`)
  keyed on the monotonic clock, and selection reconciles each cached
  measurement against it: measurements completed before a step have the step
  removed from their offset, measurements whose exchange straddled a step are
  discarded.
- Every offset the selection loop publishes is tagged with the step-ledger
  sequence it was reconciled against; the discipline task ignores an offset
  computed before a step it has since applied, closing the small window in
  which a selection racing the step syscall could still re-apply it.
- **Negative sub-second clock steps failed with `EINVAL` on Linux.** The
  `ADJ_SETOFFSET` timespec was built with `nanos / 1e9, nanos % 1e9`, which
  truncates toward zero and produced a negative `tv_nsec` for any
  backward step that was not a whole number of seconds (e.g. −250 ms →
  `(0, −250000000)`); the kernel rejects that, so a clock that ran ahead by
  more than `step_threshold_ms` could never be stepped back. The timespec is
  now normalised with `div_euclid`/`rem_euclid` (FreeBSD path simplified to
  match).
- `UnixClock::is_adjustable()` reported `true` without `CAP_SYS_TIME`. The
  probe was a read-only `adjtimex`/`ntp_adjtime` query, which needs no
  privilege, so the daemon never entered read-only mode and instead logged
  "Failed to step clock: insufficient privileges" on every poll. The probe now
  issues a privileged no-op (`ADJ_SETOFFSET` of zero on Linux; rewriting the
  current frequency on FreeBSD).
- A source that stops answering no longer keeps voting with its last
  measurement forever: NTP measurements expire after eight missed polls
  (mirrors the NTP reachability register).

### Added

- `clock.panic_restart_after` (default `8`): after that many consecutive
  offsets refused by the panic clamp the daemon exits with an error so its
  supervisor (`daemon -R`, systemd `Restart=`) restarts it and
  `allow_initial_step` can step the clock back into range, instead of logging
  "Refused implausible offset" forever. `0` restores the old behaviour.
- `PiServo::consecutive_rejects()`.

## [0.14.2]

### Changed

- Updated all dependencies to the latest stable versions.
- `aes-siv` 0.7 → 0.8 (RustCrypto `aead` 0.6 stack); internal AEAD code in
  `rtime-nts` migrated off the removed `GenericArray` type. No wire-format or
  API changes.

## [0.14.1]

### Changed

- Updated all dependencies to the latest compatible versions.

## [0.14.0]

### Added

- Full crates.io publishing metadata for the workspace: descriptions, keywords,
  categories, `readme`, `documentation`, `homepage`, and a verified MSRV
  (`rust-version = "1.88"`, the floor required by the let-chains used in the daemon).
- Crate-level (`//!`) documentation and per-crate `README.md` for every library crate.

### Changed

- The binary crate is now published as `rtimed` (the installed binary remains `rtime`),
  because the `rtime` crate name is already taken on crates.io.
- Internal path dependencies now carry version requirements so they resolve from the
  registry when published.
- Updated all dependencies to the latest stable, compatible versions.

[0.15.2]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.15.2
[0.15.1]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.15.1
[0.15.0]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.15.0
[0.14.2]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.14.2
[0.14.1]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.14.1
[0.14.0]: https://github.com/ZerosAndOnesLLC/rTime/releases/tag/v0.14.0
