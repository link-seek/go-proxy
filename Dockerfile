# go-proxy image: build the wasm engine, then run it under workerd.
# The image contains no service name, port, upstream or key — all injected at runtime.

FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY engine ./engine
RUN rustup target add wasm32-unknown-unknown \
 && cargo build --release --manifest-path engine/Cargo.toml --target wasm32-unknown-unknown

FROM debian:bookworm-slim AS runtime
ARG WORKERD_VERSION=1.20261207.1
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gettext-base \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL "https://github.com/cloudflare/workerd/releases/download/v${WORKERD_VERSION}/workerd-linux-64.gz" \
    | gunzip > /usr/local/bin/workerd \
 && chmod +x /usr/local/bin/workerd

COPY shell /app/shell
COPY --from=build /src/engine/target/wasm32-unknown-unknown/release/policy_engine.wasm /app/shell/engine.wasm
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# 8080 inside the container; the Service maps 14002/14003 -> 8080.
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
