FROM rust:1-bookworm AS chef

ENV USER=root

WORKDIR /code

RUN cargo install cargo-chef --locked --version 0.1.78 \
    && rm -rf "$CARGO_HOME/registry"

FROM chef AS planner

COPY Cargo.toml /code/Cargo.toml
COPY Cargo.lock /code/Cargo.lock
COPY src /code/src

RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS cook

COPY --from=planner /code/recipe.json recipe.json

RUN cargo chef cook --release --package inapt --recipe-path recipe.json

FROM cook AS builder

COPY Cargo.toml /code/Cargo.toml
COPY Cargo.lock /code/Cargo.lock
COPY migrations /code/migrations
COPY src /code/src

RUN cargo build --release --package inapt

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && update-ca-certificates

COPY --from=builder /code/target/release/inapt /usr/local/bin/inapt

ENTRYPOINT ["/usr/local/bin/inapt"]
