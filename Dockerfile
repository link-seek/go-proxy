FROM rust:1.85-alpine AS build
RUN apk add --no-cache musl-dev build-base perl
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY rules.tsv ./
RUN cargo build --release --target x86_64-unknown-linux-musl

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /app/target/x86_64-unknown-linux-musl/release/go-proxy /go-proxy
COPY rules.tsv /app/rules.tsv
ENV RULES_FILE=/app/rules.tsv
EXPOSE 14002
ENTRYPOINT ["/go-proxy"]
