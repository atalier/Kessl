# syntax=docker/dockerfile:1
# kessl server image. Build from the repository root (the server is part of the workspace):
#   docker build -f crates/kessl-server/Dockerfile -t kessl-server .
# or with deploy/compose.yaml.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# static musl binary, without debug info
ENV CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_STRIP=true
# The commit the server shows (build.rs): there is no repository here (.dockerignore).
ARG KESSL_COMMIT=
# The Windows app cannot be built here: the downloads folder stays empty (mount one, see
# deploy/README.md). The release workflow's "build" context holds the app there instead.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kessl-server \
    && cp target/release/kessl-server /usr/local/bin/kessl-server \
    && mkdir -p /usr/local/share/kessl/downloads /usr/local/share/doc/kessl \
    && cp LICENSE /usr/local/share/doc/kessl/
# (the release workflow's "build" context also has THIRD-PARTY-NOTICES.html there: cargo-about,
# see about.toml)

FROM alpine:3
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 kessl
COPY --from=build /usr/local/bin/kessl-server /usr/local/bin/kessl-server
# offered for download on the home page
COPY --from=build /usr/local/share/kessl/downloads/ /usr/local/share/kessl/downloads/
# the license, and the third-party notices
COPY --from=build /usr/local/share/doc/kessl/ /usr/local/share/doc/kessl/
USER kessl
ENV KESSL_HTTP_BIND=0.0.0.0:8080
EXPOSE 8080/tcp 9421/udp 9422-9471/udp
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/kessl-server"]
