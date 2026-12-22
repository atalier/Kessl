# Kessl for Android

Two apps on one core:

| Module | What | Status |
|---|---|---|
| `core` | Android library: the Rust client (`crates/kessl-android`, `libkessl.so`) and what both apps share: the session, codec choice, saved computers (encrypted with the Android Keystore), settings | Works |
| `tv` | Android TV app (`app.kessl.tv`): D-pad interface, remote, gamepad, keyboard and mouse input | First version, tested on a TCL 55C815 |
| `phone` | Phone app (`app.kessl.phone`): touch interface and input | Placeholder |

The Rust side reuses the Windows client's network session ([`crates/kessl-client-core`](../crates/kessl-client-core)):
Kyber connection, control channel, video endpoint, input endpoint. Video decodes in
MediaCodec straight onto the app's `SurfaceView`. Input reaches the host as kynput keyboard,
mouse and text packets, as the Windows client sends them.

## Build

Needs the Android SDK (`local.properties` or `ANDROID_HOME`), NDK 29.0.14206865, JDK 17+, and
for Rust: `rustup target add armv7-linux-androideabi aarch64-linux-android` and
`cargo install cargo-ndk`.

```
cd android
./gradlew :tv:assembleDebug -Pkessl.abis=armeabi-v7a   # one ABI: faster while developing
./gradlew :tv:assembleRelease                            # both ABIs (gradle.properties)
```

Gradle builds the Rust library (always optimized) with `cargo ndk` through the
`:core:cargoNdk` task. `kessl.abis` picks the Android ABIs: `armeabi-v7a` for 32-bit TVs
(most TVs, the TCL C815 included), `arm64-v8a` for phones and newer TVs, `x86_64` for an
emulator. Release builds are signed with the release key when `ANDROID_KEYSTORE_FILE` (and
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) are set, otherwise
with the debug key. `-Pkessl.version=1.2.3` sets the version (versionCode 1002003).

Every release on GitHub carries `kessl-tv-<version>.apk` (both ABIs), built by the release
workflow and signed with the key in the repository secrets (see
[release.yml](../.github/workflows/release.yml)).

## Run on a TV

Turn on the TV's developer options and network debugging, then:

```
adb connect 192.168.1.17:5555
adb install -r tv/build/outputs/apk/debug/tv-debug.apk
```

The app is in the TV's app list. To connect without typing a link on the TV, open it from adb:
the app handles `kessl://` links.

```
adb shell "am start -a android.intent.action.VIEW -d 'kessl://192.168.1.20:9420/?k=…&fp=…' app.kessl.tv"
```

Or with a one-time code (`kessl-cli host --code` on the computer), which the app looks for on
the TV's network:

```
adb shell am start -n app.kessl.tv/.StreamActivity --es target 7KQ2-M9XD-4T
```

Its log: `adb logcat -s kessl`. With statistics shown (home screen, or the session menu)
the app also logs them every 5 s. A host started with `KESSL_INPUT_DRY_RUN=1` logs the input it
receives instead of injecting it.

## Signing in to a server

"Sign in to a server" (home screen, settings) takes the server's address, then shows a QR code,
the server's `/device` page and a code. On a phone or computer, open the page (or scan the
code), sign in to the server and check that it shows the same code: the TV is then signed in
and lists the account's computers, shared ones first. The TV is a guest only: the server keeps
it out of the computers lists of the apps, and its web page shows it as "TV / phone" with a
"Sign out" button. The app token is kept encrypted with a key of the Android Keystore.

Addresses without `http://` are `https://`. Plain `http://` is allowed, for servers on the
local network.

## TV input

| Remote | Pointer mode (default) | Arrow keys mode |
|---|---|---|
| D-pad | moves the pointer, faster the longer it is held | arrow keys |
| OK | left click (hold: drag) | Enter |
| Menu | right click | right click |
| Channel/page up, down | scroll | scroll |
| 0-9 | digit keys | digit keys |
| Back | the session menu: keyboard, mode, right click, Esc, Windows key, Alt+Tab, Ctrl+Alt+Del, mute, statistics, disconnect | same |

Gamepads are **controllers** on the computer by default: each becomes a virtual Xbox 360 pad
there (DualShock 4 for Sony's), buttons, sticks and triggers as they are, the game's vibration
back (one motor on most pads). The host needs the ViGEmBus driver (see the main README).
**Select + Start** together open the session menu; the remote's Back works too. The menu (or
the home screen's settings) switches gamepads to **mouse**: left stick moves the pointer, right
stick scrolls, A left click, B right click, X Enter, Y on-screen keyboard, Select Esc, Start
the menu, L1/R1 Page Up/Down, D-pad arrow keys. A gamepad needs analog sticks to be a
controller (TV remotes are not, even those declaring gamepad keys).

USB or Bluetooth keyboards and mice go to the host as they are; the on-screen keyboard types
characters (any language) on the host.

Sound: the host's sound plays on the TV (AAudio, about 50 ms buffered). "Sound: off" in the
home screen's settings turns it off.

The TV draws the host's pointer where the host has it: moved by the TV, or by someone at the
computer. When both move it, the computer wins: the TV leaves the pointer alone until the
computer's mouse has been still for half a second (clicks still go through).

## Known limits

- The host streams its display at full size, and every guest of a display shares its
  encoder. A TV must decode the host's resolution: HEVC decoders usually go to 4K, H.264
  ones often stop at 1080p, so the app prefers the codec decoding the largest pictures.
  Downscaling on the host for small clients is still to do.
- On the TCL C815 (Realtek RTD2851, Android 11, 32-bit), the decoder has no low-latency mode
  and takes about 28 ms per 1080p HEVC frame. `adb shell screencap` does not show the video
  (a hardware plane), only the interface over it.
