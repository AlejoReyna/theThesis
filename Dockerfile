# Multi-stage build for Daredevil (supports linux/arm64 for Raspberry Pi and linux/amd64)
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY . .
RUN cargo build --release --bin daredevil --bin daredevil-actuatord

FROM gcr.io/distroless/cc-debian12:nonroot AS daredevil
COPY --from=builder /src/target/release/daredevil /usr/local/bin/daredevil
WORKDIR /app
ENTRYPOINT ["/usr/local/bin/daredevil"]
CMD ["run", "--config", "/etc/daredevil/daredevil.yaml"]

FROM gcr.io/distroless/cc-debian12:nonroot AS actuatord
COPY --from=builder /src/target/release/daredevil-actuatord /usr/local/bin/daredevil-actuatord
ENTRYPOINT ["/usr/local/bin/daredevil-actuatord"]
