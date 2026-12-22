# Kessl architecture and roadmap

Kessl is a low-latency remote desktop written in Rust. This document explains how it is built
and what comes next. For using Kessl, see the [README](../README.md) and the
[user guide](USER-GUIDE.md).

## Goals

- **Latency first.** Every frame stays on the GPU from capture to encode, and from decode to
  display. Nothing waits that does not have to.
- **Works anywhere.** Across NATs and firewalls without opening ports, with a relay as the last
  resort, and always encrypted end to end.
- **Open and self-hostable.** The app and the server are open source; anyone can run their own
  server.

## Building blocks

Kessl uses the [Kyber SDK](https://docs.kyber.tech) (sources on
[GitLab](https://gitlab.com/kyber.stream)) for transport and input, and its own native media
pipeline for video and sound.

| Kyber component | Used by Kessl for |
|---|---|
| `kymux/kynet` | QUIC connection (quinn), TLS 1.3, certificate pinning |
| `kymux/kyproto` | Multiplexed endpoints: video and audio (unreliable, with RaptorQ forward error correction), input, data, clock sync, token authentication |
| `kynput` | Input injection on the host, pointer shape, clipboard, virtual gamepads (ViGEm), keyboard capture on the client |

Kyber's media server and player are C/FFmpeg programs built for Linux; Kessl replaces them with
native, zero-copy GPU pipelines on each platform.

## How a session works

```
HOST    screen capture ──► colour conversion (GPU) ──► hardware encoder (H.264 / HEVC)
        ──► kyproto video endpoint (QUIC datagrams + RaptorQ FEC) ─────────────┐
                                                                               │ QUIC, TLS 1.3
GUEST   kyproto video endpoint ◄───────────────────────────────────────────────┘
        ──► hardware decoder ──► colour conversion and scaling (GPU) ──► display
```

| Stage | Windows | Linux (host) | Android (guest) |
|---|---|---|---|
| Capture | DXGI Desktop Duplication | X11 shared memory, or PipeWire through the screen-cast portal (Wayland) | |
| Encode | NVENC directly (NVIDIA), Media Foundation (Intel Quick Sync, AMD) | FFmpeg: NVENC, VA-API, x264/x265 | |
| Decode and display | Media Foundation (DXVA), D3D11 flip-model swap chain | | MediaCodec onto a SurfaceView |
| Sound | WASAPI loopback ► Opus ► WASAPI | PulseAudio/PipeWire monitor ► Opus | Opus ► AAudio |
| Input | Low-level keyboard hook, raw mouse, XInput ► kynput ► SendInput, ViGEm | XTest (X11) or uinput | Remote, keyboard, mouse, gamepads ► kynput |

- **Control**: a reliable kyproto data endpoint carries control messages (MessagePack):
  displays, settings, keyframe requests, files.
- **Several displays**: one video endpoint and one encoder per host display, one window each on
  the guest.
- **Network adaptation**: every 500 ms the host reads QUIC's statistics for each guest (losses,
  round trip, send buffer) and adjusts the bitrate (multiplicative decrease, additive
  increase). When the send buffer holds more than 100 ms of video it skips frames, resuming on a
  keyframe, rather than letting latency build up.
- **Security**: the host has a self-signed certificate, which guests pin by its SHA-256
  fingerprint, and checks a token from each guest: a one-time token from the server (for a
  computer of the account or of an organisation it owns, or an account the computer is shared
  with once the person at the screen accepted), the share link's access token when the
  host's user accepts links (off by default), or a token derived from a one-time code.

## Connecting across the internet

Kyber assumes a reachable address, so Kessl adds its own rendezvous and relay:
[`kessl-server`](../deploy/README.md) (Rust, axum, Postgres, one Docker image).

1. **Register.** A shared computer keeps a QUIC connection to the server's rendezvous port
   (UDP 9421) **from the same UDP socket that serves guests**, so the server sees its public
   address and port. Keepalives hold the NAT mapping open.
2. **Rendezvous.** A guest asks for the host; the server gives each side the other's candidates
   (the public address it sees, plus local and IPv6 addresses) and a one-time token.
3. **Hole punching.** Both sides send small datagrams to every candidate of the other while the
   guest starts the Kyber handshake to each; the first handshake to complete wins. This works
   through most home routers.
4. **Relay.** With no direct path after 2.5 s (symmetric NAT, carrier-grade NAT, strict
   firewalls), the server opens a relay port for the session and forwards datagrams between
   the two sides. The relay only forwards for the two holders of the session's tokens and only
   sees encrypted packets: the session is the same end-to-end encrypted Kyber session.

Accounts sign in through the browser (a device code, so single sign-on works too). Only
signed-in apps use the rendezvous and the relay. A user reaches their own computers, and the
computers whose owners shared them with it, directly or through an organisation.

**Other accounts.** Each computer has an allow list on the server (`computer_access`, edited on
its web page by its owner). The server routes a guest only to its own computers, or to a
computer that lists it. For a listed account it first sends the host the guest's identity
(`Incoming` with an `account`) and holds the route back. The host asks the person at its screen
in a process of its own (`kessl ask`: as the signed-in user under the service, so nobody signed
in means refused), and answers (`Answer`). The guest gets its route only on a yes; a no, no
answer within 30 s, or no answer from the host at all within 45 s refuses it. Hosts say whether
they can ask (`Host { confirm }`): older ones cannot, and are sent only guests that need no
question.

**Organisations.** Any account can create one (`organisations`, `organisation_members` with the
role `owner` or `member`) and becomes its owner; owners and administrators manage it, and it
keeps at least one owner (membership changes lock the organisation's row). A member shares
their own computers with it (`computer_organisations`); leaving unshares them. For the server,
an owner of an organisation a computer is shared with is a co-owner: routed without a question,
like the computer's owner (`Incoming` without an `account`, so older hosts are fine). A member is
asked like an account on the allow list. `/api/v1/computers` marks the co-owner's shared
computers (`co_owner`), so the apps do not announce a question.

**No guests without an account.** Earlier versions routed guests holding a share link or a
one-time code through the server. Anyone holding a copied link could then control the
computer from anywhere, so the server now refuses guests without an account (an old app gets a
message saying why), ignores the share ids old hosts register, and tells apps it routes no
codes. Share links are direct only (`kessl://host:9420/?k=<token>&fp=<host fp>`), and accepted
only when the host's user turns them on.

**One-time codes, on the local network.** A code is 10 characters of Crockford's base 32 (50
bits), valid 10 minutes, used once, at most 8 waiting. The guest finds its host without a
server:

- While a code is waiting, or while its user shows it on the network (off by default; `tags` is
  then empty), the host answers on UDP 9419 (bound to its own IPv4
  bind address): to `KESSL-FIND 1` probes from its own IPv4 subnets, `KESSL-HERE 1` and JSON
  `{name, port, fingerprint, tags}`. The guest broadcasts the probe on each interface (and to
  127.0.0.1) three times, 500 ms apart, and waits 2 s.
- `key = PBKDF2-HMAC-SHA256(code, "kessl code\0" + fingerprint, 100 000)`. The reply carries
  `tag = HMAC(key, "kessl code tag")` for each waiting code. The guest keeps the host whose tag
  matches, so a device posing as the host would need the code, and pins its fingerprint. It
  then sends `token = HMAC(key, "kessl code token")` as its access token. The token is bound to
  the fingerprint, so a captured token is no use with another host. Guessing the code offline
  from a tag means 2^50 PBKDF2 rounds, far beyond its 10 minutes.
- The host derives each code's token and tag once. Checking a token is a constant-time
  comparison, so a flood of attempts costs it no PBKDF2.

**Registration and limits.** With `KESSL_REGISTRATION`, anyone creates an account: a pending
`registrations` row (argon2 hash, 24 h) and a link mailed over SMTP (lettre, rustls). The account
exists once the link is confirmed (a button, since mail scanners open links). Answers never tell
whether an address has an account. Accounts carry limits (`users.max_computers`, `max_relayed`,
`max_relay_kbps`, NULL for unlimited); registered accounts get the server's defaults, other
accounts none:

- The rendezvous refuses a `Host` beyond the account's computers shared at a time (`Error`, then
  closes). Newer hosts wait for the answer to `Host` before calling themselves shared, and ask
  again every 30 s.
- The relay counts a relayed connection against the guest's account and the computer's owner
  until either side has been silent for 3 s (QUIC keep-alives flow every 500 ms each way).
- The bitrate cap is a token bucket each way at the relay (300 ms of burst). `Relay { max_kbps }`
  tells both sides; the host keeps the video at 70 % of it, leaving room for FEC (30 %) and QUIC.

With `KESSL_REGISTRATION=approval`, the link confirms the address (`registrations.confirmed_at`)
and the request waits 30 days for an administrator. Bans disable the account with a reason (shown
at sign-in and to its apps at `Hello`) and keep a SHA-256 of the address in `banned_emails`, so
the address cannot come back after deletion.

**Personal data.** `/privacy` is written from the server's settings. People download their data
(`/account/data`, JSON), rename themselves and delete their account. Self-registered accounts
unused for two years are deleted after a mail 30 days before. With `KESSL_LEGAL_RECORDS` (French
law for services open to the public: law 2004-575 art. 6, decree 2021-1362), `connection_records`
keeps account creations, web sign-ins, app connections and connection requests with their
address for a year, and `closed_accounts` a deleted account's address five years and name one
year; nothing more is collected for them. The web takes the client address from
`X-Forwarded-For` only when the connection comes from a private address (the proxy).

## Unattended access

- **Sharing at sign-in**: Kessl starts in the notification area from the user's `Run` key.
- **The Kessl service**: a LocalSystem service starts the host in the console session (its
  token moved there with `SetTokenInformation(TokenSessionId)`). Capture follows the input
  desktop, so the sign-in screen and UAC prompts are reachable; Ctrl+Alt+Del is sent with
  `SendSAS`. Files are exchanged by a process of the signed-in user (`WTSQueryUserToken`, one
  inherited pipe), never as LocalSystem.

## What works today

- Hardware video pipeline, H.264 and HEVC, up to 240 fps; several displays.
- Keyboard, mouse (absolute and relative), pointer shape, clipboard, gamepads with vibration,
  sound.
- Accounts with single sign-on or self-registration (confirmed by mail, optionally approved),
  per-account limits on sharing and on the relay, bans, a privacy page, data download and account
  deletion, legal records; rendezvous, hole punching and relay; share links on the local
  network (off by default); one-time codes on the local network, for guests without an account
  (the Android TV app included).
- Other accounts of the same server, per computer, with a question to the person at the screen.
- Organisations: their owners connect to the computers shared with them without the question.
- Adaptive bitrate and frame skipping.
- File transfer both ways, session recording (MP4, no re-encoding), several guests with shared
  control.
- Unattended access: at sign-in, or as a service from Windows startup.
- Launcher, notification area icon, overlay menu, immersive mode, metrics.
- Windows installer with automatic updates, on a Stable or Canary (pre-releases) channel; Android
  TV app; Linux host (in development).

## Roadmap

Not in a fixed order; contributions are welcome on any of these.

**Platforms**
- Linux app: host and guest, with `.deb`, `.rpm` and AppImage packages.
- Android phone and tablet app (touch input).

**Access control**
- Organisation roles from single sign-on groups.

**Quality and latency**
- AV1 on recent GPUs.
- 4:4:4 colour, for sharp text.
- End-to-end latency measured with synchronised clocks.
- More testing of NAT traversal across real-world networks.

**Features**
- Host approval: the host accepts or refuses each guest, with per-guest permissions and an
  audit log.
- Privacy mode: the host's screen stays dark and its local input blocked during a session.
- Pen and tablet input with pressure and tilt.
- Virtual displays, for hosts without a monitor.

## License

Kessl is licensed under the [GNU AGPL v3.0 or later](../LICENSE), as is the Kyber SDK it
links. See the [README](../README.md#license).
