# rTime

[![Discord](https://img.shields.io/badge/chat-Discord-5865F2?logo=discord&logoColor=white)](https://discord.gg/VXCQvUSk4Q)

A high-performance NTP/PTP time synchronization service written in Rust. rTime implements NTPv4 (RFC 5905), PTP (IEEE 1588), clock discipline, and Prometheus metrics -- all in a single, lightweight binary.

## Features

- **NTPv4 Client & Server** -- Full NTPv4 implementation with sub-millisecond accuracy
- **Network Time Security (NTS)** -- the `rtime-nts` library implements RFC 8915 record handling, cookies and AEAD; it is **not yet wired into the daemon** (see below)
- **PTP / IEEE 1588** -- Precision Time Protocol support for LAN-level synchronization
- **Clock Discipline** -- PI servo loop with step/slew hybrid adjustment
- **Source Selection** -- Marzullo's algorithm with intersection and clustering
- **Per-IP Rate Limiting** -- Token bucket rate limiter with KoD (Kiss-o'-Death) RATE responses
- **Prometheus Metrics** -- Built-in `/metrics` endpoint for monitoring
- **Structured Logging** -- JSON log output for production observability
- **Minimal Dependencies** -- No paid crates, pure Rust where possible

## Quick Start

### Install from crates.io

```bash
cargo install rtimed
```

This installs the `rtime` binary. (The crate is published as `rtimed` because the
`rtime` name on crates.io is taken by an unrelated project; the binary itself is still
named `rtime`.)

### Build from source

```bash
cargo build --release
```

The binary is produced at `target/release/rtime`.

### Run (single query)

Query an NTP server without running the daemon:

```bash
./target/release/rtime --server time.cloudflare.com -n 4
```

### Run (daemon mode)

Start the full daemon with the example config:

```bash
sudo ./target/release/rtime --config rtime.toml
```

Root (or `CAP_SYS_TIME` + `CAP_NET_BIND_SERVICE`) is required to bind port 123 and adjust the system clock.

### Dry run (no clock adjustment)

```bash
./target/release/rtime --config rtime.toml --no-discipline
```

## Configuration

rTime is configured via a TOML file. See `rtime.toml` for a complete example.
Unknown keys are ignored but logged as warnings at startup (they are usually
typos that leave a setting at its default), and accepted-but-unimplemented
settings (`nts`, `clock.interface` other than `system`, PTP `udp-ipv6` /
`p2p`) are logged as errors.

### `[general]`

| Key | Default | Description |
|-----|---------|-------------|
| `log_level` | `"info"` | Log verbosity: `trace`, `debug`, `info`, `warn`, `error`. Overridden by `--log-level`, which is overridden by `RUST_LOG` |

### `[clock]`

| Key | Default | Description |
|-----|---------|-------------|
| `discipline` | `true` | Enable clock adjustment |
| `step_threshold_ms` | `128` | Offset threshold (ms) above which the clock is stepped instead of slewed |
| `panic_threshold_ms` | `1000000` | Offset threshold (ms) above which the daemon refuses to adjust in steady state (safety; 1000 s, like `ntpd`) |
| `allow_initial_step` | `true` | Permit one unrestricted step on the first measurement after start, bypassing `panic_threshold_ms` (like `ntpd -g`) |
| `min_sources` | `2` | Agreeing sources required before the first clock correction (capped at the number of configured sources), so one reply cannot decide the initial step |
| `initial_sync_wait_secs` | `60` | How long the first correction waits for `min_sources` before proceeding with fewer |
| `panic_restart_after` | `8` | After this many consecutive offsets refused by the panic clamp, exit with an error so the supervisor restarts the daemon and `allow_initial_step` can recover the clock. `0` disables |
| `interface` | `"system"` | Clock interface. Only `system` is implemented |

### `[ntp]`

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `true` | Enable the NTP server (respond to client queries) |
| `listen` | `"0.0.0.0:123"` | Address and port to listen on |

### `[[ntp.sources]]`

Each source is an upstream NTP server to synchronize from:

| Key | Required | Description |
|-----|----------|-------------|
| `address` | Yes | `host`, `host:port`, an IPv4 literal, a bare IPv6 literal (`2001:db8::1`) or `[v6]:port`. Hostnames are resolved asynchronously with retry, re-resolved every 6 h and after repeated failures; an unresolvable source never stops the daemon |
| `min_poll` / `max_poll` | No | Poll interval bounds as log2 seconds (defaults 4 = 16 s and 10 = 1024 s). The interval adapts between them; failures back off towards `max_poll`, and Kiss-o'-Death RATE / DENY are honoured |
| `nts` | No | Reserved. NTS is not implemented in the daemon yet: setting `true` logs an error at startup and the source is queried with plain NTPv4 |

### `[metrics]`

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `true` | Enable Prometheus metrics endpoint |
| `listen` | `"127.0.0.1:9100"` | Address and port for the metrics HTTP server |

## Docker

### Build the image

```bash
docker build -t rtime .
```

### Run

```bash
docker run -d \
  --name rtime \
  --cap-add SYS_TIME \
  -p 123:123/udp \
  -v /path/to/rtime.toml:/etc/rtime/rtime.toml:ro \
  rtime
```

The image ships a default config (`deploy/rtime.docker.toml`: NTP server on
`0.0.0.0:123`, four public sources). `--cap-add SYS_TIME` lets rtime
discipline the host clock; without it the container still starts and runs
read-only. The health check (`rtime --server 127.0.0.1 -n 1 --healthcheck`)
reports healthy as soon as the local NTP server answers, synchronized or not.
`docker stop` triggers a graceful shutdown (SIGTERM is handled).

The container exposes:

| Port | Protocol | Service |
|------|----------|---------|
| 123 | UDP | NTP server |

Metrics are bound to loopback inside the container by design; scrape them via
a sidecar or `docker exec`.

## systemd

A systemd unit file is provided in `deploy/rtime.service`:

```bash
sudo cp target/release/rtime /usr/bin/rtime
sudo mkdir -p /etc/rtime /var/lib/rtime
sudo cp rtime.toml /etc/rtime/rtime.toml
sudo cp deploy/rtime.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rtime
```

The unit file includes security hardening directives (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.) and grants only the capabilities required: `CAP_SYS_TIME` and `CAP_NET_BIND_SERVICE`. It uses `Type=exec` and keeps the singleton lock in `RuntimeDirectory` (`/run/rtime`). `PrivateDevices=yes` hides `/dev/ptp*` and `/dev/pps*`; see the comment in the unit for the `DeviceAllow=` lines to use with PHC/PPS hardware.

rTime stops gracefully on SIGTERM or SIGINT. SIGHUP is logged and ignored (configuration reload is not supported; restart to apply changes).

## Metrics

When metrics are enabled, rTime exposes Prometheus-compatible metrics at `http://<listen>/metrics`. Key metrics include:

| Metric | Type | Description |
|--------|------|-------------|
| `rtime_clock_offset_seconds` | Gauge | Current system clock offset |
| `rtime_clock_jitter_seconds` | Gauge | Current clock jitter |
| `rtime_clock_frequency_ppm` | Gauge | Frequency adjustment in PPM |
| `rtime_clock_stratum` | Gauge | Current stratum level |
| `rtime_ntp_packets_received_total` | Counter | Total NTP packets received |
| `rtime_ntp_packets_sent_total` | Counter | Total NTP responses sent |
| `rtime_ntp_packets_dropped_total` | Counter | Total packets dropped (invalid) |
| `rtime_ntp_rate_limited_total` | Counter | Total requests rate-limited (KoD RATE) |
| `rtime_ntp_source_offset_seconds` | Gauge | Per-source offset (labeled by peer) |
| `rtime_ntp_source_delay_seconds` | Gauge | Per-source round-trip delay |
| `rtime_selection_truechimers` | Gauge | Number of truechimers |
| `rtime_selection_falsetickers` | Gauge | Number of falsetickers |
| `rtime_uptime_seconds` | Gauge | Daemon uptime |

## Architecture

```
rtime (binary)
  |
  +-- daemon.rs            Orchestrator: spawns and manages all tasks
  |     |
  |     +-- ntp_client.rs   Per-source NTP client polling loop
  |     +-- ntp_server.rs   NTP server (with rate limiting)
  |     +-- clock_discipline.rs  PI servo clock adjustment loop
  |
  +-- crates/
        +-- rtime-core      Timestamps, config, source selection, servo
        +-- rtime-ntp       NTPv4 packet codec, client/server logic
        +-- rtime-nts       NTS-KE and cookie handling
        +-- rtime-ptp       PTP / IEEE 1588 protocol
        +-- rtime-clock      System clock interface (adjtime, adjtimex)
        +-- rtime-net        Network utilities and timestamping
        +-- rtime-refclock   Reference clock drivers (GPS, PPS)
        +-- rtime-metrics    Prometheus exporter and metric instruments
```

The daemon runs on Tokio's multi-threaded async runtime. Each upstream NTP source gets its own client task. Measurements are sent through an MPSC channel to the selection loop, which runs Marzullo's intersection algorithm to identify truechimers, select a system peer, and compute a system offset. That offset is forwarded via a watch channel to the clock discipline task, which applies PI-controlled slew or step corrections to the system clock.

## Crates

rTime is a Cargo workspace. The daemon ships as the `rtimed` crate, and its building
blocks are published as reusable library crates:

| Crate | Description |
|-------|-------------|
| [`rtimed`](https://crates.io/crates/rtimed) | The daemon (installs the `rtime` binary) |
| [`rtime-core`](https://crates.io/crates/rtime-core) | Core types, config, and clock algorithms (Marzullo, PI servo) |
| [`rtime-ntp`](https://crates.io/crates/rtime-ntp) | NTPv4 (RFC 5905) packet codec, client, and server |
| [`rtime-nts`](https://crates.io/crates/rtime-nts) | Network Time Security (NTS, RFC 8915) |
| [`rtime-ptp`](https://crates.io/crates/rtime-ptp) | PTP / IEEE 1588 protocol |
| [`rtime-clock`](https://crates.io/crates/rtime-clock) | System clock interfaces (adjtime/adjtimex, PHC) |
| [`rtime-net`](https://crates.io/crates/rtime-net) | Network I/O with packet timestamping |
| [`rtime-refclock`](https://crates.io/crates/rtime-refclock) | Reference clock drivers (GPS, PPS) |
| [`rtime-metrics`](https://crates.io/crates/rtime-metrics) | Prometheus metrics exporter |

## CI & Releases

- **Pull requests** run checks only, on GitHub-hosted `ubuntu-latest` runners: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo doc`, and an MSRV (1.89) `cargo check`. No release builds or artifacts.
- **Security** (`.github/workflows/security.yml`) runs [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) on every PR, daily, and on demand. It fails on RustSec advisories (vulnerable, unmaintained, unsound or yanked crates), non-permissive licenses, wildcard version requirements, and crates from anywhere but crates.io. Policy lives in `deny.toml`; run it locally with `cargo deny check`.
- **Merges to `main`** don't re-run CI; the PR checks already covered the change.
- **Releases** are cut with `gh release create v<version> --generate-notes`. This repo has no release build workflow.
- **Discord announcement**: Publishing a stable release triggers `discord-release.yml`, which posts the
  changes since the previous stable release to Discord. Pre-releases aren't announced.
  The webhook is the `DISCORD_RELEASE_WEBHOOK` repo secret. To re-announce a release,
  run the workflow manually with its tag.

## Community

Questions, ideas, or want to show what you're running rTime on? Join the
[Zeros and Ones Discord](https://discord.gg/VXCQvUSk4Q). Ask in the #help forum, or chat in #general.
Bugs and feature requests go in [GitHub issues](https://github.com/ZerosAndOnesLLC/rTime/issues). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

MIT

