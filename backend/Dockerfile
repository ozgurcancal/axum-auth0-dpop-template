# syntax=docker/dockerfile:1.6

FROM rust:1.83-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf target/release/deps target/release/build

COPY . ./
RUN cargo build --release --locked

FROM debian:bookworm-slim

ENV APP_USER=authsvc \
    APP_UID=10001

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid ${APP_UID} ${APP_USER}

WORKDIR /app

COPY --from=builder /app/target/release/auth-template-backend /usr/local/bin/auth-template-backend

USER ${APP_UID}

EXPOSE 8081

ENV RUST_LOG=info

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/auth-template-backend"]
