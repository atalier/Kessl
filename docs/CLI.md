# Kessl command line reference

The Windows installer puts `kessl-cli` on the `PATH`. Use it in terminals and scripts: it runs
`kessl.exe` (which must sit next to it) with the same arguments, waits for it, shows its output
and returns its exit code; Ctrl+C stops it.

`kessl.exe` takes the same commands, but it is a Windows program, not a console one: terminals
do not wait for it, and PowerShell does not capture its output. Started without a terminal
(from a shortcut), a command logs to `%LOCALAPPDATA%\kessl\kessl-<host|connect|account>.log`.

`kessl-cli --help` and `kessl-cli <command> --help` list everything below. `kessl-cli --version`
shows the version and the commit it was built from.

## Commands

| Command | What it does |
|---|---|
| *(none)* | Opens the launcher window |
| `host` | Shares this computer with your account's computers, and with the accounts you let in, after a question on the screen (and, with `--share-link`, prints its share link; with `--code`, a one-time code) |
| `connect <link or code>` | Connects to a host that accepts its share link, or to the computer on this network that gave a one-time code |
| `login [server]` | Signs this computer in to a server (default `relay.kessl.app`): shows a code and opens the browser to approve it |
| `logout` | Signs this computer out of its server |
| `computers` | Lists the computers of your account, and those other accounts share with you |
| `reports [on\|off]` | Shows, or turns on or off, crash and connection reports |
| `update [--check] [--channel stable\|canary]` | Installs a newer Kessl (Windows asks for administrator rights); `--check` only tells. `--channel` chooses the releases from now on: `stable` (the default) or `canary` (the pre-releases too) |
| `service install\|uninstall\|status\|code\|channel` | Manages the [Kessl service](USER-GUIDE.md#the-kessl-service) (install and uninstall need an administrator terminal); `code` gets a one-time code from it, for the user at the screen; `channel [stable\|canary]` shows or sets the [channel](USER-GUIDE.md#updates) of the updates it installs (setting it needs an administrator terminal) |

## `kessl-cli host`

| Option | Meaning |
|---|---|
| `--public-addr <name/ip>` | Address written into the link (default: the primary LAN address) |
| `--bind <addr:port>` | UDP address to listen on (default `[::]:9420`) |
| `--share-link` | Let people connect with this computer's link, and print it. Anyone who has the link can see and control this computer. Off by default |
| `--code` | Print a [one-time code](USER-GUIDE.md#one-time-code): one person on this network can connect with it, once, within 10 minutes |
| `--new-token` | New access token: revokes every link shared before |
| `--config-dir <dir>` | Folder of the host certificate and token |
| `--view-only` | Ignore keyboard, mouse and clipboard from guests |
| `--visible` | Show this computer's name to the others [on this network](USER-GUIDE.md#computers-on-this-network); they still need a code, the link or your account to connect |
| `--no-server` | Not through the server this computer is signed in to (needs `--share-link` or `--code`) |
| `--test-pattern` | Stream a moving test pattern instead of the desktop |

Not signed in to a server, or with `--no-server`, `host` needs `--share-link` or `--code`: nobody
could connect otherwise. With the Kessl service running, `host` refuses to start: get a code
with `service code` instead. `service install` takes `--view-only`, `--no-server` and `--share-link` too.

## `kessl-cli connect`

Connect with one of:

| Argument | Meaning |
|---|---|
| `<link>` | A share link (`kessl://…`), of a host that accepts it, or a one-time code |
| `--code <code>` | A one-time code (`XXXX-XXXX-XX`, any case): the computer on this network that gave it. Nothing is saved |
| `--computer <name or id>` | A computer of your account, or one shared with you (the person there accepts first), through the server |

Options:

| Option | Meaning |
|---|---|
| `--bitrate <Mbit/s>` | The most the video may use (default 20); less when the network carries less |
| `--fixed-bitrate` | Always send `--bitrate`, whatever the network (no adaptation) |
| `--fps <n>` | Maximum frame rate (default 60; up to the host's refresh rate, 240 at most) |
| `--codec h264\|hevc` | Preferred codec (only codecs this computer can decode are offered) |
| `--display <id>` | Host display to show, one window each (repeatable; the ids are in the host log) |
| `--all-displays` | Show every host display, one window each |
| `--fullscreen` | Start in fullscreen |
| `--no-audio` | Do not play the host's sound |
| `--no-input` | Watch only: send no keyboard, mouse, gamepad or clipboard |
| `--send <file>` | Send this file to the host once connected (repeatable) |
| `--record` | Record every window from the start |

## Examples

```
# Share on the local network only, view-only, and print the link
kessl-cli host --no-server --share-link --view-only

# Let one person on this network in, with a code, then connect from their computer
kessl-cli host --no-server --code
kessl-cli connect --code 7KQ2-M9XD-4T

# Share a computer behind a router that forwards UDP 9420
kessl-cli host --no-server --share-link --public-addr my-home.example.org

# Connect at 120 fps, 50 Mbit/s, HEVC, every display
kessl-cli connect --computer GAMING-PC --fps 120 --bitrate 50 --codec hevc --all-displays

# Send two files and disconnect when done (Ctrl+Alt+`)
kessl-cli connect "kessl://…" --send report.pdf --send data.zip

# Install the service, view-only, from an administrator terminal
kessl-cli service install --view-only
```

## Environment variables

| Variable | Meaning |
|---|---|
| `RUST_LOG=debug` | Verbose logs: per-stream statistics every second; on the host, what the network lets through to each guest |
| `KESSL_CONFIG_DIR` | Keep the configuration (host identity, settings, recent hosts, server account) in another folder |
| `KESSL_NO_BROWSER=1` | Do not open the browser when signing in: print the address instead |
| `KESSL_FORCE_RELAY=1` | Guest: skip direct connections and always use the relay (testing) |
| `KESSL_UPDATE_URL` | Another update manifest (testing); `off` turns update checks off |
| `KESSL_UPDATE_RELEASES_URL` | Another list of releases, for the Canary channel (testing) |
| `KESSL_ENCODER=nvenc\|mf` | Host: force the NVIDIA (NVENC) or Media Foundation encoder (troubleshooting) |
| `KESSL_MF_DYNAMIC_BITRATE=1` | Host: change the bitrate of a Media Foundation encoder in place instead of recreating it (for encoders known to honour it; Intel Quick Sync does not) |
| `KESSL_TEST_NOISE=1` | Host with `--test-pattern`: add a noise band, to load the encoder in network tests |
| `KESSL_SENTRY_DSN` | Where crash reports go (overrides the built-in one; empty turns them off) |
| `KESSL_SENTRY_DEBUG=1` | Show what the crash reporting library does |

## Silent installation

For administrators deploying Kessl:

```
msiexec /i kessl-<version>-windows-x64.msi /qn
```

The installer puts Kessl in `%ProgramFiles%\Kessl` with `kessl-cli` on the `PATH`, adds it to the
Start menu, registers `kessl://` links, and allows it through Windows Firewall.
