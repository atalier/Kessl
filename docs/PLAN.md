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
- **Security**: the host has a self-signed certificate; links carry its SHA-256 fingerprint,
  which the guest pins, and an access token, which the host checks.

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
signed-in apps use the rendezvous and the relay, and a user reaches only their own computers.

**Guests without an account.** A link through the server
(`kessl://server:9421/?k=<token>&fp=<host fp>&r=<server fp>&s=<share id>`) names a share id,
the first 16 bytes of SHA-256("kessl share id\0" + token): the server routes the guest without
knowing the token, which the host checks as for a direct link. **One-time codes** (10 Crockford
base32 characters, valid 10 minutes, once) route by an id derived from the code and
authenticate with SHA-256("kessl code token\0" + code + "\0" + host fingerprint): a server
that presented another certificate would not get a valid token.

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
- Share links, one-time codes, accounts with single sign-on, rendezvous, hole punching and
  relay.
- Adaptive bitrate and frame skipping.
- File transfer both ways, session recording (MP4, no re-encoding), several guests with shared
  control.
- Unattended access: at sign-in, or as a service from Windows startup.
- Launcher, notification area icon, overlay menu, immersive mode, metrics.
- Windows installer with automatic updates; Android TV app; Linux host (in development).

## Roadmap

Not in a fixed order; contributions are welcome on any of these.

**Platforms**
- Linux app: host and guest, with `.deb`, `.rpm` and AppImage packages.
- Android phone and tablet app (touch input).
- One-time codes in the Android app.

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
