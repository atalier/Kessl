# Contributing to Kessl

Thanks for helping. Bug reports, ideas, documentation and code are all welcome.

- [Reporting a bug](#reporting-a-bug)
- [Build](#build)
- [Project layout](#project-layout)
- [Running and testing](#running-and-testing)
- [Pull requests](#pull-requests)
- [Releases](#releases)
- [License](#license)

## Reporting a bug

Open an [issue](https://github.com/atalier/kessl/issues) with:

- what you did, what you expected, and what happened;
- the version (bottom of the launcher, or `kessl-cli --version`), Windows version and GPU of
  both computers;
- whether the connection was on the local network, direct over the internet or relayed;
- the log: `%LOCALAPPDATA%\kessl\kessl.log` (run with `RUST_LOG=debug` for more). Check it for
  anything private first.

Security issues: please don't open a public issue. Contact the maintainers privately through
[GitHub's security advisories](https://github.com/atalier/kessl/security/advisories/new).

## Build

### Windows app

Needs a recent stable Rust toolchain with the MSVC target, and the Windows SDK (its `rc.exe`
compiles the icon, version information and manifest of the programs).

```
cargo build --release
```

This gives `target\release\kessl.exe` (the app) and `target\release\kessl-cli.exe` (to run it
from a terminal). The Kyber SDK crates are fetched from
[GitLab](https://gitlab.com/kyber.stream), pinned to a commit in [`Cargo.toml`](Cargo.toml).

Programs are linked with the static C runtime ([`.cargo/config.toml`](.cargo/config.toml)): no
Visual C++ redistributable needed. `kessl.exe` is a Windows program, not a console one (no
console window when started from Explorer); `kessl-cli.exe` is the console front for it.

The version shown in the app comes from `Cargo.toml` and the commit from git
([`build/version.rs`](build/version.rs)), or from `KESSL_COMMIT` when building without the
repository.

### Windows installer

[`packaging/windows/build.ps1`](packaging/windows/build.ps1) builds the MSI from
[`packaging/windows/kessl.wxs`](packaging/windows/kessl.wxs) with [WiX 7](https://wixtoolset.org):

```
dotnet tool install --global wix
wix eula accept wix7
./packaging/windows/build.ps1 -Version 0.2.0 -Out dist/kessl-0.2.0-windows-x64.msi
```

### Server

`cargo build --release -p kessl-server` (Linux or Windows), or the Docker image from
[`deploy/`](deploy/README.md) (`docker compose up -d --build`).

### Android TV app

See [android/README.md](android/README.md): Android SDK and NDK, `cargo-ndk`, then Gradle.

### Linux host (in development)

The host side builds on Linux (`kessl-host`, `kessl-media`): X11 or PipeWire screen-cast portal
capture, FFmpeg encoding (NVENC, VA-API, x264), PulseAudio/PipeWire sound, XTest or uinput
input. It needs the development packages of FFmpeg, PipeWire, PulseAudio, libxcb and clang. There
is no Linux app yet: run the host on its own with

```
cargo run -p kessl-host --example host -- [--test-pattern] [port]
```

and connect from a Windows guest with the link it prints (the example accepts its share link).

## Project layout

| Path | What |
|---|---|
| [`src/`](src) | The `kessl` app: command line, launcher, account and server sign-in, Windows service, updates, crash reports |
| [`crates/kessl-proto`](crates/kessl-proto) | Wire protocol: control messages and share links |
| [`crates/kessl-net`](crates/kessl-net) | Transport: Kyber over QUIC (quinn), identity, file transfer |
| [`crates/kessl-media`](crates/kessl-media) | Capture, encode, decode: DXGI, D3D11, NVENC, Media Foundation on Windows; X11, PipeWire, FFmpeg on Linux; MP4 recording |
| [`crates/kessl-host`](crates/kessl-host) | Host: video pipeline per display, bitrate adaptation, sound, input injection, guest sessions |
| [`crates/kessl-client-core`](crates/kessl-client-core) | Client session shared by every platform: network, statistics, quality reports |
| [`crates/kessl-client`](crates/kessl-client) | Windows client: decoding, rendering, overlay, input capture |
| [`crates/kessl-ui`](crates/kessl-ui) | egui on Direct3D 11 and Win32, notification area icon |
| [`crates/kessl-server`](crates/kessl-server) | Server: accounts, web administration, single sign-on, rendezvous and relay |
| [`crates/kessl-android`](crates/kessl-android) | JNI library for the Android apps |
| [`android/`](android) | Android TV and phone apps (Kotlin) |
| [`deploy/`](deploy) | Docker Compose for the server |
| [`packaging/`](packaging) | Windows installer |
| [`docs/`](docs) | User guide, CLI reference, [architecture and roadmap](docs/PLAN.md) |

## Running and testing

```
cargo test --workspace
```

Tests that need Postgres are ignored by default. Start a database (for example
`docker run -d -p 15432:5432 -e POSTGRES_PASSWORD=dev postgres:17-alpine`), then:

```
DATABASE_URL=postgres://postgres:dev@localhost:15432/postgres cargo test -p kessl-server -- --ignored
```

### Tips for testing the app

- **Keep your own settings out of it.** Point `KESSL_CONFIG_DIR` and `LOCALAPPDATA` to scratch
  folders, and set `KESSL_SENTRY_DSN=` (empty) so no reports are sent.
- **Host and guest on one computer.** `kessl-cli host --share-link --no-server --test-pattern
  --bind 127.0.0.1:19500` and `kessl-cli connect <link> --no-input --no-audio`: the test pattern needs no real desktop,
  and `--no-input` stops both sides fighting over your mouse.
- **Input without risk.** `KESSL_INPUT_DRY_RUN=1` on the host logs the input it receives instead
  of injecting it.
- **Bad networks.** `KESSL_TEST_NOISE=1` with `--test-pattern` loads the encoder like real
  content; put a lossy UDP proxy between both sides to see the bitrate adaptation work.
- **Relay.** `KESSL_FORCE_RELAY=1` on the guest skips direct connections.
- **Local server.** Run `kessl-server` with `DATABASE_URL`, `KESSL_PUBLIC_URL`, and
  `KESSL_ADMIN_EMAIL`/`KESSL_ADMIN_PASSWORD` to create the first administrator; see the
  [server configuration](deploy/README.md#configuration).
- **Verbose logs.** `RUST_LOG=debug` prints per-stream statistics every second.

## Pull requests

1. Fork, and branch from `main`.
2. Keep a pull request to one change. For a large one, open an issue first to agree on the
   approach.
3. Run `cargo test --workspace` before pushing (CI runs it on Windows). Follow the style of the
   code around your change; don't reformat files you don't otherwise touch.
4. Update the documentation with the behaviour you change: [README](README.md),
   [user guide](docs/USER-GUIDE.md), [CLI reference](docs/CLI.md),
   [server guide](deploy/README.md).

**Writing style.** In anything people read (UI, messages, docs), the product is "Kessl", capital
K. Technical names stay lowercase: `kessl://`, `kessl.exe`, `kessl-cli`, crates, config
folders, environment variables (`KESSL_*`).

**Commit messages** say what changed and why, in the imperative or as a short title
("Linux host: X11 and portal capture, FFmpeg encoding"). They also set the version of the next
release (see below).

## Releases

Every push to `main` (except documentation-only changes) is tested, built and published as a
GitHub release by [`.github/workflows/release.yml`](.github/workflows/release.yml):

- `kessl-<version>-windows-x64.msi` and `.zip`: the Windows app (the zip with `kessl.pdb`, for
  crash reports);
- `kessl-server-<version>-linux-x64.tar.gz`: the server as a static binary;
- `kessl-tv-<version>.apk`: the Android TV app;
- `latest.json`: the update manifest the apps read;
- the server image `ghcr.io/atalier/kessl:<version>` and `:latest`, whose home page links to
  the installer of the same release.

**Pre-releases** come from tags on `develop`. Tag a commit of `develop` with the next release's
version and a label, then push the tag:

```
git tag v0.3.0-canary.1 && git push origin v0.3.0-canary.1
```

The same workflow builds it and publishes a GitHub pre-release (the image as
`:<version>` and `:canary`). Apps on the **Canary** update channel get it; **Stable** never
does. Number the next ones `v0.3.0-canary.2` and so on. The workflow refuses a tag that is not on
`develop`, has no label, or does not come after the latest release. Once `develop` is merged into
`main`, GitVersion counts the tag and the release is `0.3.0`. Its installer replaces the
pre-releases' installers, which carry the same Windows Installer version, 0.3.0.

[GitVersion](https://gitversion.net) numbers releases from the tags and commit messages
([`GitVersion.yml`](GitVersion.yml)): each release is the previous one + 1 patch. In a commit
message, `+semver: minor` (or `feature`) bumps the minor version, `+semver: major` (or
`breaking`) the major one. `[skip ci]` in the last commit message of a push releases nothing;
those changes go out with the next release. The version in `Cargo.toml` is only for local
builds.

Signing (Windows with Azure Artifact Signing, Android with the release key) and the crash
report address come from repository secrets and variables, documented at the top of the
release workflow. Without them, the release is built unsigned and a warning says so.

## License

Kessl is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE).
By contributing, you agree that your contributions are licensed under the same terms.

New dependencies must be compatible with the AGPL: MIT, Apache-2.0, BSD, ISC, Zlib and the like
are fine. Releases ship the licenses of every crate compiled in (`THIRD-PARTY-NOTICES.html`, made
by [cargo-about](https://github.com/EmbarkStudios/cargo-about) from [`about.toml`](about.toml)),
and the release fails on a license `about.toml` does not list: check with the maintainers before
adding one. To see the notices locally:

```
cargo install cargo-about --locked --features cli
cargo about generate --fail -o target/THIRD-PARTY-NOTICES.html about.hbs
```

Forks must follow [TRADEMARKS.md](TRADEMARKS.md).
