# syntax=docker/dockerfile:1
# Static musl build on a distroless base (design §6.3). Not built in CI yet.

FROM rust:1.99-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY templates ./templates
COPY static ./static
COPY locales ./locales
RUN cargo build --release --locked --target x86_64-unknown-linux-musl \
 && mkdir -p /out/var/lib/ikepass \
 && cp target/x86_64-unknown-linux-musl/release/ikepass /out/ikepass

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ikepass /usr/bin/ikepass
COPY --from=build --chown=65532:65532 /out/var/lib/ikepass /var/lib/ikepass
USER 65532:65532
EXPOSE 443
ENTRYPOINT ["/usr/bin/ikepass"]
CMD ["serve", "--config", "/etc/ikepass/config.toml"]
