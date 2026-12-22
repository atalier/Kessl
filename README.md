# Kessl: open-source, low-latency remote desktop

**Kessl lets you use another computer from anywhere, as if you were sitting in front of it.**
It is a free, open-source remote desktop app built for low latency: smooth enough to play
games, fast enough to work all day on a remote machine, and simple enough to help a relative
over the phone. Remote access, unattended access, game streaming and remote support, in one app
you can also self-host.

<p align="center">
  <img src="docs/images/launcher.png" alt="The Kessl launcher: remote access to your computers, local network, settings" width="420">
</p>

- **Low latency, high frame rate.** Hardware video encoding (NVIDIA NVENC, Intel Quick Sync,
  AMD) and decoding, H.264 or HEVC, up to 240 fps. The picture adapts to the network on its own.
- **Works across the internet without opening ports.** Kessl connects the two computers
  directly (NAT hole punching) and relays the session when no direct path exists.
- **End-to-end encrypted.** Even when relayed, the server only sees encrypted packets.
- **Safe by default.** Through a server, your own computers connect, and other accounts only
  if you share with them and someone at the screen accepts (an organisation's owners excepted).
  Nothing a stranger could copy, such as a link, opens yours. On your own network, a one-time
  code lets one person in once, and a share link is an explicit choice.
- **Unattended access.** Reach your own computers at any time, sign-in screen and UAC prompts
  included.
- **Everything you expect:** sound, clipboard, file transfer, several monitors, gamepads (Xbox
  controllers), session recording, several guests at once.
- **Self-hostable.** The server is open source too: run your own with Docker in a few minutes,
  with single sign-on (Microsoft Entra ID, Google, Keycloak…).

Kessl is an open-source alternative to proprietary remote desktop tools such as Parsec,
TeamViewer and AnyDesk.<sup>*</sup>

<sub>* Parsec, TeamViewer and AnyDesk are trademarks of their respective owners. Kessl is an
independent project, not affiliated with or endorsed by them.</sub>

## Download and install

| Platform | Share this computer (host) | Use another computer (client) | Download |
|---|---|---|---|
| Windows 11 | Yes | Yes | `kessl-<version>-windows-x64.msi` |
| Android TV | | Yes | `kessl-tv-<version>.apk` |
| Linux | In development | Not yet | |
| macOS | Not yet | Not yet | |

Get the latest version from the **[releases page](https://github.com/atalier/kessl/releases/latest)**.

**Windows:** run the `.msi` installer. Kessl appears in the Start menu, and keeps itself up to
date. (Prefer not to install? The `.zip` of the same release runs as is.)

**Android TV:** install the `.apk` on the TV (sideload it, for example with a USB stick and a
file manager, or with `adb install`). See [android/README.md](android/README.md).

## Get started

Open **Kessl** from the Start menu.

### Your own computers, from anywhere

In the **Remote access** tab of each of your computers, click **Sign in** (with Kessl's server,
`relay.kessl.app`, or your own) and approve the sign-in in your browser. On the computer to
reach, click **Enable hosting** (and tick **Host when Kessl starts** to keep it on). It then
shows as online under **Your computers** on the others: click **Connect**, wherever you are. To
reach a computer even when nobody is signed in to it, see **Startup** under **Settings**.

To let someone else in, add their account to the computer on the server's web page: they see
it under **Shared with you**, and each time they connect, the person at the computer's screen
accepts or refuses. To share with a team, create an organisation on the web page and share the
computer with it: its owners connect without the question, its members like anyone else.

### A one-time code, on your own network

To let someone in once, with no account: in the **Local network** tab, click **Get a code** and
read it out. They type it in Kessl on a computer or an Android TV on the same network, and
connect. A code works once, within 10 minutes.

### A share link, on your own network

Off by default. In the **Local network** tab, click **Enable local hosting** and confirm, then
**Copy the link** and send it. Whoever opens it connects: Kessl opens by itself
when the link is clicked. The link is like a password: anyone who has it can see and control
your computer while local hosting is on. It points straight at your computer, so it works on
its network (or through a port you open), never through a server. **Disable local hosting**
stops the link; the next one is new.

### During a session

Your keyboard, mouse and gamepads go to the remote computer, and you hear its sound. The small
button at the top of the window opens the menu: displays, fullscreen, quality, metrics, files,
recording, Ctrl+Alt+Del and disconnect.

| Shortcut | Action |
|---|---|
| Ctrl+Alt+Enter | Fullscreen |
| Ctrl+Shift+Alt+Z | Give the mouse and keyboard back to your computer |
| Ctrl+Shift+I | Immersive mode: Alt+Tab and the Windows key go to the remote computer |
| Ctrl+Alt+End | Send Ctrl+Alt+Del |
| Ctrl+Alt+` (the key under Esc) | Disconnect |

The **[user guide](docs/USER-GUIDE.md)** covers everything else: files, recording, gamepads,
several monitors, unattended access, privacy and reports, troubleshooting.

---

## Going further

### Command line

Kessl installs `kessl-cli`, to script it from a terminal:

```
kessl-cli host                         # share this computer with your other computers
kessl-cli host --share-link            # also accept its share link, and print it
kessl-cli host --code                  # print a one-time code for someone on this network
kessl-cli connect "kessl://…"          # connect with a link
kessl-cli connect --code 7KQ2-M9XD-4T  # connect with a one-time code
kessl-cli login                        # sign in to relay.kessl.app (or: kessl-cli login kessl.example.org)
kessl-cli computers                    # list your computers
kessl-cli connect --computer DESKTOP-PC
kessl-cli service install              # share from Windows startup (administrator)
```

Every command and option, and the environment variables, are in the
**[CLI reference](docs/CLI.md)**.

### Self-host the server

The Kessl server holds the accounts, connects the apps across the internet (rendezvous, hole
punching) and relays sessions that cannot go direct. It is one small binary next to Postgres,
run with Docker Compose:

```
cd deploy
cp .env.example .env    # set POSTGRES_PASSWORD, KESSL_PUBLIC_URL, KESSL_ADMIN_EMAIL
docker compose up -d --build
```

It comes with a web administration (users, computers, connection and session statistics),
single sign-on through any OpenID Connect provider, and offers the app for download to its
users. In the app, type your server's address instead of `relay.kessl.app` when signing in.
See **[deploy/README.md](deploy/README.md)** for ports, configuration, TLS and security.

### Networking

| Port | Where | For |
|---|---|---|
| UDP 9420 | host | direct connections with a share link or a one-time code (forward it only to use a link across the internet) |
| UDP 9419 | host | finding computers on the local network, only while a one-time code is waiting or the computer is [shown on the network](docs/USER-GUIDE.md#computers-on-this-network) |
| TCP 8080 | server | web administration and app API, behind a TLS reverse proxy |
| UDP 9421 | server | rendezvous |
| UDP 9422–9471 | server | relay, one port per relayed session |

Through a server, nothing needs forwarding on the computers themselves.

### How it works

Kessl is written in Rust. The host captures the screen (DXGI Desktop Duplication on Windows),
encodes it on the GPU (NVENC directly, or Media Foundation for Intel and AMD) and sends it
over QUIC with forward error correction, using the [Kyber SDK](https://docs.kyber.tech/docs/)
for transport and input. The client decodes it with DXVA (MediaCodec on Android) and presents
it with a flip-model swap chain. The host adjusts the bitrate to each guest's network every
500 ms and skips frames rather than letting latency build up.

[docs/PLAN.md](docs/PLAN.md) describes the architecture and the roadmap.

### Build from source

```
cargo build --release
```

Needs a recent stable Rust toolchain with MSVC and the Windows SDK. See
**[CONTRIBUTING.md](CONTRIBUTING.md)** for the details, the project layout, tests and how
releases are made.

## Contributing

Bug reports, ideas and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright © Atalier and the Kessl contributors.

Kessl is free software under the [GNU Affero General Public License v3.0 or later](LICENSE)
(AGPL-3.0-or-later), like the [Kyber SDK](https://gitlab.com/kyber.stream) it is built on. In
short: you may use, study, change and share Kessl, for any purpose, including commercially. If
you distribute it, or let people use a modified version over a network (a hosted server, say),
you must share its complete source code under the same license.

The license covers the code, not the name: see [TRADEMARKS.md](TRADEMARKS.md) for using the
Kessl name and logo. The other open-source components Kessl uses keep their own licenses
(MIT, Apache-2.0, BSD and similar).
