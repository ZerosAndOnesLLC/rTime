FROM rust:1.100-trixie AS builder
WORKDIR /build
COPY . .
# --locked: build exactly the dependency set that cargo-deny audited.
RUN cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y ca-certificates libcap2-bin && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/rtime /usr/bin/rtime
COPY deploy/rtime.docker.toml /etc/rtime/rtime.toml
# File capabilities are *permitted* only (no effective bit): rtime raises them
# itself at startup. The image therefore still starts when the runtime does
# not grant CAP_SYS_TIME (it then runs read-only); pass `--cap-add SYS_TIME`
# to let it discipline the host clock.
RUN setcap 'cap_sys_time,cap_net_bind_service+p' /usr/bin/rtime
RUN useradd -r -s /usr/sbin/nologin rtime
USER rtime
EXPOSE 123/udp
# Liveness: the local NTP server answers (unsynchronized counts as alive).
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s \
    CMD ["/usr/bin/rtime", "--server", "127.0.0.1", "-n", "1", "--healthcheck"]
ENTRYPOINT ["/usr/bin/rtime"]
CMD ["--config", "/etc/rtime/rtime.toml"]
