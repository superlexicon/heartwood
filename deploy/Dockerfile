FROM rust:1.85-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . .
RUN cargo build --release --bin reference-core-api --bin reference-side-app --bin cluster-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*

COPY --from=builder /workspace/target/release/reference-core-api /usr/local/bin/reference-core-api
COPY --from=builder /workspace/target/release/reference-side-app /usr/local/bin/reference-side-app
COPY --from=builder /workspace/target/release/cluster-cli /usr/local/bin/cluster-cli
COPY apps/reference-core-api/migrations /etc/platform/migrations

EXPOSE 8080 9100
ENTRYPOINT ["/usr/local/bin/reference-core-api"]
