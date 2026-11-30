use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RtimeConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub clock: ClockConfig,
    #[serde(default)]
    pub ntp: NtpConfig,
    #[serde(default)]
    pub ptp: PtpConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub management: ManagementConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClockConfig {
    #[serde(default = "default_true")]
    pub discipline: bool,
    #[serde(default = "default_step_threshold_ms")]
    pub step_threshold_ms: f64,
    #[serde(default = "default_panic_threshold_ms")]
    pub panic_threshold_ms: f64,
    #[serde(default = "default_true")]
    pub allow_initial_step: bool,
    /// After this many *consecutive* offsets rejected by the panic clamp, the
    /// daemon exits with an error so its supervisor (`daemon -R` / systemd
    /// `Restart=`) restarts it and the `allow_initial_step` bypass can step
    /// the clock back into range. Without this a clock that drifts past
    /// `panic_threshold_ms` — e.g. after a long VM suspend — is stranded
    /// forever. Mirrors chrony's `maxchange ... <exit>` and `ntpd -g`.
    /// `0` disables the restart and just keeps logging. Default: 8.
    #[serde(default = "default_panic_restart_after")]
    pub panic_restart_after: u32,
    /// Number of agreeing sources (truechimers) required before the first
    /// clock correction is made, so one unauthenticated reply cannot decide
    /// the initial (unbounded) step. Capped at the number of configured
    /// sources; after `initial_sync_wait_secs` fewer are accepted.
    #[serde(default = "default_min_sources")]
    pub min_sources: u32,
    /// How long to wait for `min_sources` agreeing sources before the first
    /// correction proceeds with fewer.
    #[serde(default = "default_initial_sync_wait_secs")]
    pub initial_sync_wait_secs: u64,
    #[serde(default = "default_clock_interface")]
    pub interface: String,
}

impl Default for ClockConfig {
    fn default() -> Self {
        Self {
            discipline: true,
            step_threshold_ms: default_step_threshold_ms(),
            panic_threshold_ms: default_panic_threshold_ms(),
            allow_initial_step: true,
            panic_restart_after: default_panic_restart_after(),
            min_sources: default_min_sources(),
            initial_sync_wait_secs: default_initial_sync_wait_secs(),
            interface: default_clock_interface(),
        }
    }
}

fn default_panic_restart_after() -> u32 {
    8
}

fn default_min_sources() -> u32 {
    2
}

fn default_initial_sync_wait_secs() -> u64 {
    60
}

fn default_true() -> bool {
    true
}

fn default_step_threshold_ms() -> f64 {
    128.0
}

fn default_panic_threshold_ms() -> f64 {
    // 1000 seconds — matches the classic `ntpd` panic default. The previous
    // value (1s) was a steady-state-tracking guard masquerading as the panic
    // threshold; in practice it stranded clocks whenever a VM was suspended
    // for longer than a second. The cold-boot bypass (`allow_initial_step`)
    // still handles offsets larger than this on first sample.
    1_000_000.0
}

fn default_clock_interface() -> String {
    "system".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct NtpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ntp_listen")]
    pub listen: String,
    #[serde(default = "default_rate_limit")]
    pub rate_limit: f64,
    #[serde(default = "default_rate_burst")]
    pub rate_burst: u32,
    #[serde(default)]
    pub nts: NtsConfig,
    #[serde(default)]
    pub sources: Vec<NtpSourceConfig>,
}

impl Default for NtpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_ntp_listen(),
            rate_limit: default_rate_limit(),
            rate_burst: default_rate_burst(),
            nts: NtsConfig::default(),
            sources: Vec::new(),
        }
    }
}

fn default_ntp_listen() -> String {
    "127.0.0.1:123".into()
}

fn default_rate_limit() -> f64 {
    16.0
}

fn default_rate_burst() -> u32 {
    32
}

#[derive(Debug, Clone, Deserialize)]
pub struct NtsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_nts_ke_listen")]
    pub ke_listen: String,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
}

impl Default for NtsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ke_listen: default_nts_ke_listen(),
            certificate: None,
            private_key: None,
        }
    }
}

fn default_nts_ke_listen() -> String {
    "127.0.0.1:4460".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct NtpSourceConfig {
    pub address: String,
    #[serde(default)]
    pub nts: bool,
    #[serde(default = "default_min_poll")]
    pub min_poll: i8,
    #[serde(default = "default_max_poll")]
    pub max_poll: i8,
}

fn default_min_poll() -> i8 {
    4
}

fn default_max_poll() -> i8 {
    10
}

#[derive(Debug, Clone, Deserialize)]
pub struct PtpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domain: u8,
    #[serde(default = "default_ptp_interface")]
    pub interface: String,
    #[serde(default = "default_ptp_transport")]
    pub transport: String,
    #[serde(default = "default_priority")]
    pub priority1: u8,
    #[serde(default = "default_priority")]
    pub priority2: u8,
    #[serde(default = "default_delay_mechanism")]
    pub delay_mechanism: String,
}

impl Default for PtpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            domain: 0,
            interface: default_ptp_interface(),
            transport: default_ptp_transport(),
            priority1: default_priority(),
            priority2: default_priority(),
            delay_mechanism: default_delay_mechanism(),
        }
    }
}

fn default_ptp_interface() -> String {
    "eth0".into()
}

fn default_ptp_transport() -> String {
    "udp-ipv4".into()
}

fn default_priority() -> u8 {
    128
}

fn default_delay_mechanism() -> String {
    "e2e".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_metrics_listen")]
    pub listen: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_metrics_listen(),
        }
    }
}

fn default_metrics_listen() -> String {
    "127.0.0.1:9100".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManagementConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_management_listen")]
    pub listen: String,
    /// Optional bearer token for API authentication.
    /// If set, all management API requests must include
    /// `Authorization: Bearer <token>` header.
    pub api_key: Option<String>,
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_management_listen(),
            api_key: None,
        }
    }
}

fn default_management_listen() -> String {
    "127.0.0.1:9200".into()
}

impl RtimeConfig {
    /// Validate configuration values after deserialization.
    /// Returns an error describing the first invalid value found.
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Clock thresholds must be positive and finite
        if !self.clock.step_threshold_ms.is_finite() || self.clock.step_threshold_ms <= 0.0 {
            return Err(ConfigError::InvalidValue(
                "clock.step_threshold_ms must be a positive finite number".into(),
            ));
        }
        if !self.clock.panic_threshold_ms.is_finite() || self.clock.panic_threshold_ms <= 0.0 {
            return Err(ConfigError::InvalidValue(
                "clock.panic_threshold_ms must be a positive finite number".into(),
            ));
        }
        if self.clock.step_threshold_ms >= self.clock.panic_threshold_ms {
            return Err(ConfigError::InvalidValue(format!(
                "clock.step_threshold_ms ({}) must be less than clock.panic_threshold_ms ({})",
                self.clock.step_threshold_ms, self.clock.panic_threshold_ms
            )));
        }

        // Rate limiting values
        if self.clock.min_sources == 0 {
            return Err(ConfigError::InvalidValue(
                "clock.min_sources must be at least 1".into(),
            ));
        }

        if !self.ntp.rate_limit.is_finite() || self.ntp.rate_limit <= 0.0 {
            return Err(ConfigError::InvalidValue(
                "ntp.rate_limit must be a positive finite number".into(),
            ));
        }
        if self.ntp.rate_burst == 0 {
            return Err(ConfigError::InvalidValue(
                "ntp.rate_burst must be greater than 0".into(),
            ));
        }

        // Validate poll intervals for each source
        for (i, source) in self.ntp.sources.iter().enumerate() {
            if source.min_poll < 0 || source.min_poll > 17 {
                return Err(ConfigError::InvalidValue(format!(
                    "ntp.sources[{}].min_poll must be between 0 and 17",
                    i
                )));
            }
            if source.max_poll < 0 || source.max_poll > 17 {
                return Err(ConfigError::InvalidValue(format!(
                    "ntp.sources[{}].max_poll must be between 0 and 17",
                    i
                )));
            }
            if source.min_poll > source.max_poll {
                return Err(ConfigError::InvalidValue(format!(
                    "ntp.sources[{}].min_poll must be <= max_poll",
                    i
                )));
            }
        }

        // Validate listen addresses are parseable
        self.ntp
            .listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| {
                ConfigError::InvalidValue(format!(
                    "invalid ntp.listen address: {}",
                    self.ntp.listen
                ))
            })?;
        if self.metrics.enabled {
            self.metrics
                .listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| {
                    ConfigError::InvalidValue(format!(
                        "invalid metrics.listen address: {}",
                        self.metrics.listen
                    ))
                })?;
        }
        if self.management.enabled {
            self.management
                .listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| {
                    ConfigError::InvalidValue(format!(
                        "invalid management.listen address: {}",
                        self.management.listen
                    ))
                })?;
        }
        if self.ntp.nts.enabled {
            self.ntp
                .nts
                .ke_listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| {
                    ConfigError::InvalidValue(format!(
                        "invalid nts.ke_listen address: {}",
                        self.ntp.nts.ke_listen
                    ))
                })?;

            // Validate certificate and key files exist and are not world-readable
            let cert_path = self.ntp.nts.certificate.as_deref().ok_or_else(|| {
                ConfigError::InvalidValue("nts.certificate is required when NTS is enabled".into())
            })?;
            let key_path = self.ntp.nts.private_key.as_deref().ok_or_else(|| {
                ConfigError::InvalidValue("nts.private_key is required when NTS is enabled".into())
            })?;
            for (label, path) in [
                ("nts.certificate", cert_path),
                ("nts.private_key", key_path),
            ] {
                let meta = std::fs::metadata(path).map_err(|e| {
                    ConfigError::InvalidValue(format!("{} file '{}': {}", label, path, e))
                })?;
                if !meta.is_file() {
                    return Err(ConfigError::InvalidValue(format!(
                        "{} path '{}' is not a regular file",
                        label, path
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode();
                    if mode & 0o004 != 0 {
                        return Err(ConfigError::InvalidValue(format!(
                            "{} file '{}' is world-readable (mode {:o}); tighten permissions",
                            label, path, mode
                        )));
                    }
                }
            }
        }

        // Reject empty or whitespace-only API keys
        if self
            .management
            .api_key
            .as_ref()
            .is_some_and(|k| k.trim().is_empty())
        {
            return Err(ConfigError::InvalidValue(
                "management.api_key must not be empty or whitespace-only".into(),
            ));
        }

        // Non-loopback management/metrics checks
        let mgmt_addr: std::net::SocketAddr = self
            .management
            .listen
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:9200".parse().unwrap());
        if self.management.enabled
            && !mgmt_addr.ip().is_loopback()
            && self.management.api_key.is_none()
        {
            return Err(ConfigError::InvalidValue(format!(
                "management API on non-loopback address {} requires api_key to be set",
                self.management.listen
            )));
        }

        let metrics_addr: std::net::SocketAddr = self
            .metrics
            .listen
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:9100".parse().unwrap());
        if self.metrics.enabled && !metrics_addr.ip().is_loopback() {
            return Err(ConfigError::InvalidValue(format!(
                "metrics endpoint on non-loopback address {} is not allowed (bind to loopback or use a reverse proxy)",
                self.metrics.listen
            )));
        }

        Ok(())
    }
}

/// Configuration validation errors.
impl RtimeConfig {
    /// Non-fatal problems with the configuration that operators must be told
    /// about (settings that are accepted for compatibility but have no
    /// effect). Logged at error level at startup.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for source in self.ntp.sources.iter().filter(|s| s.nts) {
            out.push(format!(
                "ntp.sources '{}': nts = true is not supported yet; this source uses \
                 UNAUTHENTICATED NTPv4. Remove `nts = true` to silence this warning.",
                source.address
            ));
        }
        if self.ntp.nts.enabled {
            out.push(
                "ntp.nts.enabled = true is not supported yet; no NTS-KE listener is started".into(),
            );
        }
        if self.clock.interface != "system" {
            out.push(format!(
                "clock.interface = '{}' is not supported yet; the system clock is disciplined",
                self.clock.interface
            ));
        }
        if self.ptp.enabled {
            if self.ptp.transport != "udp-ipv4" {
                out.push(format!(
                    "ptp.transport = '{}' is not supported; using udp-ipv4",
                    self.ptp.transport
                ));
            }
            if self.ptp.delay_mechanism != "e2e" {
                out.push(format!(
                    "ptp.delay_mechanism = '{}' is not supported; using e2e",
                    self.ptp.delay_mechanism
                ));
            }
        }
        out
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid config value: {0}")]
    InvalidValue(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(address: &str) -> NtpSourceConfig {
        NtpSourceConfig {
            address: address.into(),
            nts: false,
            min_poll: default_min_poll(),
            max_poll: default_max_poll(),
        }
    }

    fn assert_rejected(mutate: impl FnOnce(&mut RtimeConfig), needle: &str) {
        let mut config = RtimeConfig::default();
        mutate(&mut config);
        match config.validate() {
            Ok(()) => panic!("expected rejection containing '{needle}'"),
            Err(ConfigError::InvalidValue(msg)) => {
                assert!(msg.contains(needle), "'{msg}' does not mention '{needle}'")
            }
        }
    }

    #[test]
    fn defaults_are_valid() {
        RtimeConfig::default().validate().unwrap();
        assert!(RtimeConfig::default().warnings().is_empty());
    }

    #[test]
    fn clock_thresholds_rejected() {
        assert_rejected(|c| c.clock.step_threshold_ms = 0.0, "step_threshold_ms");
        assert_rejected(
            |c| c.clock.step_threshold_ms = f64::NAN,
            "step_threshold_ms",
        );
        assert_rejected(|c| c.clock.panic_threshold_ms = -1.0, "panic_threshold_ms");
        assert_rejected(
            |c| c.clock.panic_threshold_ms = f64::INFINITY,
            "panic_threshold_ms",
        );
        assert_rejected(
            |c| {
                c.clock.step_threshold_ms = 500.0;
                c.clock.panic_threshold_ms = 500.0;
            },
            "must be less than",
        );
        assert_rejected(|c| c.clock.min_sources = 0, "min_sources");
    }

    #[test]
    fn rate_limit_rejected() {
        assert_rejected(|c| c.ntp.rate_limit = 0.0, "rate_limit");
        assert_rejected(|c| c.ntp.rate_limit = f64::NAN, "rate_limit");
        assert_rejected(|c| c.ntp.rate_burst = 0, "rate_burst");
    }

    #[test]
    fn poll_bounds_rejected() {
        assert_rejected(
            |c| {
                c.ntp.sources.push(NtpSourceConfig {
                    min_poll: -1,
                    ..source("a")
                })
            },
            "min_poll must be between",
        );
        assert_rejected(
            |c| {
                c.ntp.sources.push(NtpSourceConfig {
                    max_poll: 18,
                    ..source("a")
                })
            },
            "max_poll must be between",
        );
        assert_rejected(
            |c| {
                c.ntp.sources.push(source("ok"));
                c.ntp.sources.push(NtpSourceConfig {
                    min_poll: 8,
                    max_poll: 6,
                    ..source("b")
                });
            },
            "ntp.sources[1].min_poll must be <= max_poll",
        );
    }

    #[test]
    fn listen_addresses_rejected() {
        assert_rejected(|c| c.ntp.listen = "not-an-addr".into(), "ntp.listen");
        assert_rejected(|c| c.metrics.listen = "nope".into(), "metrics.listen");
        assert_rejected(|c| c.management.listen = "nope".into(), "management.listen");
        // Disabled services are not validated.
        let mut c = RtimeConfig::default();
        c.metrics.enabled = false;
        c.metrics.listen = "nope".into();
        c.management.enabled = false;
        c.management.listen = "nope".into();
        c.validate().unwrap();
    }

    #[test]
    fn exposure_rules() {
        assert_rejected(|c| c.metrics.listen = "0.0.0.0:9100".into(), "non-loopback");
        assert_rejected(
            |c| c.management.listen = "0.0.0.0:9200".into(),
            "requires api_key",
        );
        assert_rejected(|c| c.management.api_key = Some("   ".into()), "api_key");
        let mut c = RtimeConfig::default();
        c.management.listen = "0.0.0.0:9200".into();
        c.management.api_key = Some("secret".into());
        c.validate().unwrap();
    }

    #[test]
    fn nts_server_requires_readable_private_files() {
        assert_rejected(
            |c| {
                c.ntp.nts.enabled = true;
                c.ntp.nts.ke_listen = "bad".into();
            },
            "ke_listen",
        );
        assert_rejected(|c| c.ntp.nts.enabled = true, "nts.certificate is required");
        assert_rejected(
            |c| {
                c.ntp.nts.enabled = true;
                c.ntp.nts.certificate = Some("/nonexistent/cert.pem".into());
                c.ntp.nts.private_key = Some("/nonexistent/key.pem".into());
            },
            "nts.certificate file",
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("rtime-cfg-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let cert = dir.join("cert.pem");
            let key = dir.join("key.pem");
            std::fs::write(&cert, "c").unwrap();
            std::fs::write(&key, "k").unwrap();
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o640)).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
            let (cert_s, key_s) = (
                cert.to_string_lossy().into_owned(),
                key.to_string_lossy().into_owned(),
            );
            assert_rejected(
                |c| {
                    c.ntp.nts.enabled = true;
                    c.ntp.nts.certificate = Some(cert_s.clone());
                    c.ntp.nts.private_key = Some(key_s.clone());
                },
                "world-readable",
            );
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut c = RtimeConfig::default();
            c.ntp.nts.enabled = true;
            c.ntp.nts.certificate = Some(cert_s.clone());
            c.ntp.nts.private_key = Some(key_s.clone());
            c.validate().unwrap();
            assert_rejected(
                |c| {
                    c.ntp.nts.enabled = true;
                    c.ntp.nts.certificate = Some(dir.to_string_lossy().into_owned());
                    c.ntp.nts.private_key = Some(key_s.clone());
                },
                "not a regular file",
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn warnings_for_accepted_but_unimplemented_settings() {
        let mut c = RtimeConfig::default();
        c.ntp.sources.push(NtpSourceConfig {
            nts: true,
            ..source("nts.example")
        });
        c.clock.interface = "ptp0".into();
        // PTP settings only warn when PTP is enabled.
        c.ptp.transport = "udp-ipv6".into();
        assert_eq!(c.warnings().len(), 2);
        c.ptp.enabled = true;
        c.ptp.delay_mechanism = "p2p".into();
        let w = c.warnings();
        assert_eq!(w.len(), 4, "{w:?}");
        assert!(w[0].contains("nts.example") && w[0].contains("UNAUTHENTICATED"));
    }
}
