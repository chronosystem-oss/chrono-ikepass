# syntax=docker/dockerfile:1
# ikepass container image (design §6.3): a static musl binary on distroless, non-root,
# read-only-root friendly. Build: docker build -t ikepass:dev .
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 .

ARG RUST_VERSION=1.99.1

FROM rust:${RUST_VERSION}-alpine AS build
# alpine's Rust targets *-unknown-linux-musl and links statically by default.
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY templates ./templates
COPY static ./static
COPY locales ./locales
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
 && install -D -m 0755 target/release/ikepass /out/usr/bin/ikepass \
 && install -d -m 0700 /out/var/lib/ikepass \
 && install -d -m 0755 /out/etc/ikepass \
 && /out/usr/bin/ikepass version

FROM gcr.io/distroless/static-debian13:nonroot
ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="ikepass" \
      org.opencontainers.image.description="Per-device, time-limited IKEv2 VPN approval via OIDC, with FreeRADIUS rlm_rest integration" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.vendor="The ikepass Authors"
COPY --from=build /out/usr/bin/ikepass /usr/bin/ikepass
COPY --from=build --chown=65532:65532 /out/var/lib/ikepass /var/lib/ikepass
COPY --from=build /out/etc/ikepass /etc/ikepass
USER 65532:65532
ENV IKEPASS_CONFIG=/etc/ikepass/config.toml
VOLUME ["/var/lib/ikepass"]
EXPOSE 443
# Asks the metrics listener (loopback inside the container) for /healthz.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/bin/ikepass", "healthcheck"]
ENTRYPOINT ["/usr/bin/ikepass"]
CMD ["serve"]
