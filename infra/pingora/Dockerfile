# syntax=docker/dockerfile:1.6

FROM rust:1.83-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf target/release/deps target/release/build

COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim

ENV APP_USER=edge \
    APP_UID=10001

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid ${APP_UID} ${APP_USER}

COPY --from=builder /app/target/release/auth-template-edge /usr/local/bin/auth-template-edge

RUN mkdir -p /app/certs && chown ${APP_UID}:${APP_UID} /app/certs

USER ${APP_UID}

EXPOSE 80 443

ENTRYPOINT ["/usr/local/bin/auth-template-edge"]
