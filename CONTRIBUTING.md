# Contributing to Chrono IKEPass

Thank you for your interest. Chrono IKEPass is small and security-sensitive, so changes are kept
focused and well tested.

## Before you start

- Open an issue to discuss anything larger than a bug fix
- Security problems: see SECURITY.md, not the issue tracker
- The design is in docs/design.md (Japanese) and the threat model in docs/threat-model.md; the
  decisions per milestone are in docs/dev-notes.md. Changes that alter behaviour described there
  should update those documents in the same pull request

## Development

Requirements: Rust 1.100 or later (stable), a C compiler (bundled SQLite and ring). No OpenSSL.
Docker for the integration tests and the container image.

Run the local gate before you push. It is the same list the pre-push hook runs
(`lefthook install` once; pre-commit runs `cargo fmt --check` and clippy):

```sh
scripts/check.sh    # publish check, fmt --check, clippy -D warnings, test --locked, deny check, audit
```

The pieces, one by one:

```sh
scripts/check_publish.sh                      # gitleaks, private paths, AI attribution (needs gitleaks)
cargo build
cargo test                                    # unit + integration (temporary SQLite, free ports)
cargo fmt --check
cargo clippy --all-targets -- -D warnings     # clippy::pedantic is on in Cargo.toml [lints]
cargo deny check                              # licences, advisories, bans (deny.toml)
cargo audit                                   # same exceptions in .cargo/audit.toml
scripts/it-radius.sh                          # FreeRADIUS + eapol_test in Docker (~20 s)
scripts/it-ike.sh                             # strongSwan x2 + FreeRADIUS in Docker (~2 min)
docker build -t ikepass:dev . && scripts/container-smoke.sh ikepass:dev
```

Run it locally:

```sh
cp examples/config.example.toml ./config.toml   # adjust; tls.mode = "proxy" needs no certificate
printf 'k1 = "base64:%s"\n' "$(head -c32 /dev/urandom | base64)" > keys.toml && chmod 400 keys.toml
export IKEPASS_RADIUS_TOKEN="$(head -c32 /dev/urandom | base64)"
export IKEPASS_DAE_SECRET_GW1="$(head -c24 /dev/urandom | base64)"
export IKEPASS_OIDC_CLIENT_SECRET='...'          # when [oidc] is configured
cargo run -- config check --config ./config.toml
cargo run -- serve --config ./config.toml
```

## Guidelines

- rustls only; no OpenSSL or native-tls in the dependency graph (enforced by deny.toml)
- New dependencies need a reason in the pull request and must pass `cargo deny check`
- Never log or store secrets in clear text; use `secrecy` types and keep them out of `Debug`
- Every user-visible string goes into both `locales/en` and `locales/ja` (`cargo test i18n` checks)
- Tests for new behaviour; the integration scripts for anything touching RADIUS, DAE or profiles
- Example data uses `example.com` (RFC 2606) and documentation addresses (RFC 5737 / RFC 3849)
- No `unwrap`, `expect`, `panic!`, `todo!` or `dbg!` outside tests (denied in Cargo.toml); no `unsafe`
- A closed set of values (status, OS, channel, ...) is an enum with fixed spellings
  (`domain::text_enum::text_enum!`), not a `String` compared with literals
- Fix a pedantic warning rather than allow it. A lint that does not fit goes into `[lints.clippy]`
  with a reason; a local `#[allow]` or `#[expect]` carries `reason = "..."`
- Commit messages: imperative mood, explain why

## Licence

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 licence, shall be dual licensed as MIT OR
Apache-2.0, without any additional terms or conditions.
