FROM rust:1.85-alpine AS build
ARG TARGETARCH
RUN apk add --no-cache musl-dev build-base perl
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY rules.tsv ./
# 原生构建：amd64 runner 编 x86_64-musl，arm64 runner 编 aarch64-musl（无 QEMU）
RUN case "$TARGETARCH" in \
      amd64) TARGET=x86_64-unknown-linux-musl ;; \
      arm64) TARGET=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported TARGETARCH=$TARGETARCH"; exit 1 ;; \
    esac \
 && cargo build --release --target "$TARGET" \
 && cp "target/$TARGET/release/go-proxy" /go-proxy

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /go-proxy /go-proxy
COPY rules.tsv /app/rules.tsv
ENV RULES_FILE=/app/rules.tsv
EXPOSE 14002
ENTRYPOINT ["/go-proxy"]
