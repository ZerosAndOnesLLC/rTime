#![forbid(unsafe_code)]

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tracing::{error, info, warn};

use rtime_core::config::RtimeConfig;
use rtime_core::timestamp::NtpTimestamp;
use rtime_ntp::client;
use rtime_ntp::packet::{NTP_HEADER_SIZE, NtpPacket};

mod clock_discipline;
mod daemon;
mod management;
mod measurement;
mod ntp_client;
mod ntp_server;
mod ptp_node;
#[cfg(unix)]
mod single_instance;

#[derive(Parser)]
#[command(
    name = "rtime",
    version,
    about = "rTime - NTP/PTP time synchronization service"
)]
struct Cli {
    /// NTP server to query (host:port or just host for default port 123)
    #[arg(short, long)]
    server: Option<String>,

    /// Number of queries to send
    #[arg(short = 'n', long, default_value = "4")]
    count: u32,

    /// Path to config file
    #[arg(short, long, default_value = "/etc/rtime/rtime.toml")]
    config: String,

    /// Run without adjusting system clock
    #[arg(long)]
    no_discipline: bool,

    /// Log level (overrides `general.log_level` from the config file;
    /// `RUST_LOG` overrides both)
    #[arg(short, long)]
    log_level: Option<String>,

    /// Output logs as JSON (structured logging)
    #[arg(long)]
    json_log: bool,

    /// With --server: liveness check. Exit 0 if the server answers at all,
    /// even while it is unsynchronized (stratum 16). Used by container
    /// health checks.
    #[arg(long, requires = "server")]
    healthcheck: bool,
}

fn resolve_server(server: &str) -> Result<SocketAddr> {
    let spec = ntp_client::parse_source_spec(server)?;
    (spec.host.as_str(), spec.port)
        .to_socket_addrs()
        .context("failed to resolve server address")?
        .next()
        .context("no addresses found for server")
}

/// One synchronous NTP exchange. With `liveness_only`, any well-formed reply
/// echoing our cookie counts, including an unsynchronized server's.
fn query_ntp_server(addr: SocketAddr, liveness_only: bool) -> Result<client::NtpResult> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let socket = UdpSocket::bind(bind).context("failed to bind UDP socket")?;
    socket
        .connect(addr)
        .context("failed to connect UDP socket")?;
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .context("failed to set socket timeout")?;

    // Random cookie: unpredictable, and does not leak the local clock.
    let cookie = NtpTimestamp::from_raw(rand::random::<u64>());
    let request_bytes = client::build_request(cookie).serialize();

    let t1 = NtpTimestamp::now();
    socket
        .send(&request_bytes)
        .context("failed to send NTP request")?;

    let mut buf = [0u8; 512];
    loop {
        let len = socket
            .recv(&mut buf)
            .context("failed to receive NTP response (timeout?)")?;
        let t4 = NtpTimestamp::now();

        if len < NTP_HEADER_SIZE {
            continue;
        }
        let Ok(response) = NtpPacket::parse(&buf[..len]) else {
            continue;
        };
        match client::process_response(&response, t1, t4, cookie) {
            Ok(result) => return Ok(result),
            Err(client::ClientError::OriginMismatch) => continue,
            Err(client::ClientError::Unsynchronized(..)) if liveness_only => {
                return Ok(client::NtpResult {
                    offset: rtime_core::timestamp::NtpDuration::ZERO,
                    delay: rtime_core::timestamp::NtpDuration::between(t1, t4),
                    stratum: response.stratum,
                    leap_indicator: response.leap_indicator,
                    root_delay: rtime_core::timestamp::NtpDuration::ZERO,
                    root_dispersion: rtime_core::timestamp::NtpDuration::ZERO,
                    reference_id: response.reference_id,
                    precision: response.precision,
                });
            }
            Err(e) => return Err(e).context("failed to process response"),
        }
    }
}

/// Raise capabilities granted as file-permitted (`setcap ...+p`) to
/// effective. Container images ship the binary that way so it still starts
/// when the runtime does not grant `CAP_SYS_TIME` (it then runs read-only).
#[cfg(target_os = "linux")]
fn raise_capabilities() {
    use caps::{CapSet, Capability};
    for cap in [Capability::CAP_SYS_TIME, Capability::CAP_NET_BIND_SERVICE] {
        let permitted = caps::has_cap(None, CapSet::Permitted, cap).unwrap_or(false);
        let effective = caps::has_cap(None, CapSet::Effective, cap).unwrap_or(false);
        if permitted
            && !effective
            && let Err(e) = caps::raise(None, CapSet::Effective, cap)
        {
            tracing::warn!("Could not raise {}: {}", cap, e);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn raise_capabilities() {}

/// Resolve when the process is asked to stop: SIGTERM or SIGINT. SIGHUP is
/// logged and ignored (configuration reload is not supported; restart to
/// apply changes) instead of killing the daemon.
#[cfg(unix)]
async fn shutdown_signal() -> &'static str {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    let mut hup = signal(SignalKind::hangup()).ok();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return "SIGINT",
            Some(()) = async { match term.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {
                return "SIGTERM";
            }
            Some(()) = async { match hup.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {
                info!("Received SIGHUP: configuration reload is not supported; restart rtime to apply changes");
            }
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> &'static str {
    let _ = tokio::signal::ctrl_c().await;
    "Ctrl+C"
}

/// How long to wait for tasks to stop after a shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// A loaded configuration plus what should be reported about it once
/// logging is up.
struct LoadedConfig {
    config: RtimeConfig,
    /// `None` if the file did not exist (defaults are used).
    path: Option<String>,
    /// Keys in the file that rtime does not recognise (likely typos).
    unknown_keys: Vec<String>,
}

/// Load the rTime configuration from a TOML file. Returns a default config
/// if the file does not exist. Does not log (logging is configured from the
/// result).
fn load_config(path: &str) -> Result<LoadedConfig> {
    let p = Path::new(path);
    if !p.exists() {
        return Ok(LoadedConfig {
            config: RtimeConfig::default(),
            path: None,
            unknown_keys: Vec::new(),
        });
    }

    let contents = std::fs::read_to_string(p)
        .with_context(|| format!("failed to read config file: {}", p.display()))?;
    let config: RtimeConfig = toml::from_str(&contents)
        .with_context(|| format!("failed to parse config file: {}", p.display()))?;
    let unknown_keys = toml::from_str::<toml::Table>(&contents)
        .map(|t| unknown_config_keys(&t))
        .unwrap_or_default();

    Ok(LoadedConfig {
        config,
        path: Some(p.display().to_string()),
        unknown_keys,
    })
}

/// Keys accepted in each config table. Unknown keys are tolerated (so a
/// config written for a newer version still loads) but reported, since they
/// are usually typos that silently leave a setting at its default.
const CONFIG_SCHEMA: &[(&str, &[&str])] = &[
    (
        "",
        &["general", "clock", "ntp", "ptp", "metrics", "management"],
    ),
    ("general", &["log_level"]),
    (
        "clock",
        &[
            "discipline",
            "step_threshold_ms",
            "panic_threshold_ms",
            "allow_initial_step",
            "panic_restart_after",
            "min_sources",
            "initial_sync_wait_secs",
            "interface",
        ],
    ),
    (
        "ntp",
        &[
            "enabled",
            "listen",
            "rate_limit",
            "rate_burst",
            "nts",
            "sources",
        ],
    ),
    (
        "ntp.nts",
        &["enabled", "ke_listen", "certificate", "private_key"],
    ),
    ("ntp.sources", &["address", "nts", "min_poll", "max_poll"]),
    (
        "ptp",
        &[
            "enabled",
            "domain",
            "interface",
            "transport",
            "priority1",
            "priority2",
            "delay_mechanism",
        ],
    ),
    ("metrics", &["enabled", "listen"]),
    ("management", &["enabled", "listen", "api_key"]),
];

fn unknown_config_keys(root: &toml::Table) -> Vec<String> {
    fn walk(table: &toml::Table, path: &str, out: &mut Vec<String>) {
        let Some((_, known)) = CONFIG_SCHEMA.iter().find(|(p, _)| *p == path) else {
            return;
        };
        for (key, value) in table {
            let full = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            if !known.contains(&key.as_str()) {
                out.push(full);
                continue;
            }
            match value {
                toml::Value::Table(t) => walk(t, &full, out),
                toml::Value::Array(items) => {
                    for item in items {
                        if let toml::Value::Table(t) = item {
                            walk(t, &full, out);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(root, "", &mut out);
    out
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Daemon mode reads the config before logging starts so that
    // `general.log_level` can take effect.
    let loaded = if cli.server.is_none() {
        Some(load_config(&cli.config)?)
    } else {
        None
    };

    // Precedence: RUST_LOG, then --log-level, then general.log_level.
    let level = cli
        .log_level
        .clone()
        .or_else(|| loaded.as_ref().map(|l| l.config.general.log_level.clone()))
        .unwrap_or_else(|| "info".to_string());
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&level));

    if cli.json_log {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    raise_capabilities();

    if let Some(server) = &cli.server {
        // Single-query mode: query a specific NTP server.
        run_single_query(server, cli.count, cli.healthcheck).await
    } else {
        // Refuse to start when another instance actually holds the lock;
        // warn and continue when the lockfile path isn't writable.
        // Skipped above for one-shot --server queries.
        #[cfg(unix)]
        let _instance_lock = match single_instance::acquire("rtime") {
            Ok(lock) => Some(lock),
            Err(single_instance::InstanceLockError::AlreadyRunning(pid)) => {
                eprintln!("rtime: another instance is already running (pid {pid})");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("rtime: warning: singleton lock unavailable: {e} (continuing)");
                None
            }
        };

        // Daemon mode: run the full daemon.
        let LoadedConfig {
            mut config,
            path,
            unknown_keys,
        } = loaded.context("daemon mode without a loaded config")?;
        match &path {
            Some(p) => info!("Loaded config from {}", p),
            None => info!("Config file not found at {}, using defaults", cli.config),
        }
        for key in &unknown_keys {
            warn!("Configuration: unknown key `{}` is ignored (typo?)", key);
        }
        config
            .validate()
            .context("configuration validation failed")?;
        for warning in config.warnings() {
            error!("Configuration: {}", warning);
        }

        if cli.no_discipline {
            config.clock.discipline = false;
        }

        info!("rTime v{}", env!("CARGO_PKG_VERSION"));
        info!(
            "Config: {} NTP sources, server={}, listen={}, management={}",
            config.ntp.sources.len(),
            if config.ntp.enabled {
                "enabled"
            } else {
                "disabled"
            },
            config.ntp.listen,
            if config.management.enabled {
                config.management.listen.as_str()
            } else {
                "disabled"
            },
        );

        let mut daemon = daemon::Daemon::new(config);
        let shutdown_tx = daemon.shutdown_sender();

        // Graceful shutdown: on SIGTERM/SIGINT ask every task to stop and let
        // `run` finish (bounded by SHUTDOWN_GRACE) instead of dropping it.
        let run = daemon.run();
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => result,
            signal = shutdown_signal() => {
                info!("Received {}, shutting down", signal);
                let _ = shutdown_tx.send(true);
                match tokio::time::timeout(SHUTDOWN_GRACE, &mut run).await {
                    Ok(result) => result,
                    Err(_) => {
                        error!("Tasks did not stop within {}s; exiting", SHUTDOWN_GRACE.as_secs());
                        Ok(())
                    }
                }
            }
        }
    }
}

/// Run the single-query mode against a specific NTP server.
async fn run_single_query(server: &str, count: u32, liveness_only: bool) -> Result<()> {
    let addr = resolve_server(server)?;
    info!("Querying NTP server: {} ({})", server, addr);

    let mut offsets = Vec::new();
    let mut delays = Vec::new();

    for i in 0..count {
        let query = tokio::task::spawn_blocking(move || query_ntp_server(addr, liveness_only))
            .await
            .context("query task failed")?;
        match query {
            Ok(result) => {
                let offset_ms = result.offset.to_millis_f64();
                let delay_ms = result.delay.to_millis_f64();

                info!(
                    "[{}/{}] offset: {:+.3}ms, delay: {:.3}ms, stratum: {}",
                    i + 1,
                    count,
                    offset_ms,
                    delay_ms,
                    result.stratum,
                );

                offsets.push(offset_ms);
                delays.push(delay_ms);
            }
            Err(e) => {
                error!("[{}/{}] query failed: {}", i + 1, count, e);
            }
        }

        if i + 1 < count {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    if !offsets.is_empty() {
        let avg_offset: f64 = offsets.iter().sum::<f64>() / offsets.len() as f64;
        let avg_delay: f64 = delays.iter().sum::<f64>() / delays.len() as f64;
        let min_delay: f64 = delays.iter().cloned().fold(f64::INFINITY, f64::min);

        // Compute jitter (RMS of successive differences)
        let jitter = if offsets.len() > 1 {
            let sum_sq: f64 = offsets.windows(2).map(|w| (w[1] - w[0]).powi(2)).sum();
            (sum_sq / (offsets.len() - 1) as f64).sqrt()
        } else {
            0.0
        };

        println!();
        println!("--- {} NTP statistics ---", server);
        println!(
            "{} queries, avg offset: {:+.3}ms, avg delay: {:.3}ms, min delay: {:.3}ms, jitter: {:.3}ms",
            offsets.len(),
            avg_offset,
            avg_delay,
            min_delay,
            jitter,
        );
    }

    if offsets.is_empty() {
        bail!("no successful responses from {}", server);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_keys_are_reported_with_path() {
        let table: toml::Table = toml::from_str(
            r#"
            [general]
            log_level = "debug"
            loglevel = "x"

            [clock]
            step_treshold_ms = 5

            [[ntp.sources]]
            address = "a"
            minpoll = 3

            [bogus]
            k = 1
            "#,
        )
        .unwrap();
        let mut keys = unknown_config_keys(&table);
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "bogus",
                "clock.step_treshold_ms",
                "general.loglevel",
                "ntp.sources.minpoll"
            ]
        );
    }

    #[test]
    fn sample_configs_have_no_unknown_keys() {
        for path in ["rtime.toml", "deploy/rtime.docker.toml"] {
            let text = std::fs::read_to_string(path).unwrap();
            let table: toml::Table = toml::from_str(&text).unwrap();
            assert!(
                unknown_config_keys(&table).is_empty(),
                "{path}: {:?}",
                unknown_config_keys(&table)
            );
        }
    }
}
