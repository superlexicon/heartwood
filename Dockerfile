# Multi-stage Pure-Rust build for Heartwood 5+ Node Mysticeti-BFT Cluster
FROM rust:1.85-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler && rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/heartwood
COPY . .
RUN cargo build --release -p hwood-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/heartwood/target/release/hwood /usr/local/bin/hwood
VOLUME ["/var/lib/heartwood"]
EXPOSE 18080 19080
ENTRYPOINT ["/usr/local/bin/hwood"]
CMD ["up", "--nodes", "5", "--base-http-port", "18080", "--data-dir", "/var/lib/heartwood"]
