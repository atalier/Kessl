# Kessl user guide

Everything Kessl does, for people who use it. To get started, see the
[README](../README.md#get-started). For the command line, see the [CLI reference](CLI.md).

- [Words used here](#words-used-here)
- [The launcher](#the-launcher)
- [Ways to connect](#ways-to-connect)
- [Unattended access](#unattended-access)
- [During a session](#during-a-session)
- [Keyboard, mouse and gamepads](#keyboard-mouse-and-gamepads)
- [Several guests](#several-guests)
- [Files and recording](#files-and-recording)
- [Quality and network](#quality-and-network)
- [Updates](#updates)
- [Privacy: crash and connection reports](#privacy-crash-and-connection-reports)
- [Troubleshooting](#troubleshooting)

## Words used here

- **Host**: the computer being shared, the one you want to reach.
- **Guest** (or client): the computer you use to reach it.
- **Server**: the Kessl server that signs you in and connects your computers across the
  internet. By default, Kessl's public server `relay.kessl.app`; you can
  [run your own](../deploy/README.md).

## The launcher

Starting Kessl opens the **launcher** window, in three tabs:

- **Remote access**: sign in to a server, connect to any of your computers, **Enable hosting**
  so that they can connect to this one, and **Host when Kessl starts**.
- **Local network**: paste a `kessl://` link or type a one-time code, the computers you
  connected to with a link (their links are stored encrypted for your Windows user), **Enable
  local hosting**, and **Get a code**.
- **Settings**: the client stream (the most bitrate, the frame rate, the codec, whether to lower the
  bitrate on a slow network, control or watch only, every display at once, fullscreen),
  startup, the notification area, and whether reports are sent.

Closing the launcher keeps Kessl running in the **notification area** (this computer stays
reachable, and open sessions stay open). Click its icon to show the window again, or
right-click it to turn **Hosting** on or off, copy this computer's link (when local hosting is
on), or **Quit Kessl**. Untick **Keep Kessl running in the notification area
when I close this window** to quit when the window closes.

## Ways to connect

Through a server, **your own computers connect**: those signed in to the same account. Other
people connect only if you put their account on your computer's list, and only once someone at
your computer's screen accepts. Nothing a stranger could copy, such as a link, opens your
computer through a server. On your own network, a one-time code lets one person in, once, and
a share link is something you turn on.

### Your computers

**Sign in** shows a code and opens your browser on the server: sign in there (password or
single sign-on), check that the code matches, and approve. The app never sees your password.
Each computer signed in to the same account then lists the others under **Your computers**.
Those where hosting is enabled show as online: the others
connect to them from anywhere, with no port to open on either side.

You can sign a computer out from the server's web page at any time (a lost laptop, say), and
an administrator can too.

No account yet? If the server takes registrations, its sign-in page has **Create one**: give
your email, a name and a password, then open the link the server mails you and confirm. Some
servers then have an administrator approve each account: you get a mail once they answer.
Accounts created this way may be limited, and **Account** on the server's web page shows how:

- **Computers shared at a time**: a computer shared beyond that shows why, and is shared as soon
  as another one stops.
- **Relayed connections at a time** and **relayed bitrate**: when two computers find no direct
  path, the server's relay carries the connection. Only those count, and the video stays under
  the bitrate (the session shows it). Direct connections are not limited.

The server's administrator can change them.

**Account** is also where you change your name, download everything the server keeps about you
(**Download my data**) and delete your account. The server's **Privacy** page, linked at the
bottom of each page, says what it keeps and for how long. An account you created yourself and do
not use for two years (no sign-in, no computer connected) is deleted, after a mail 30 days
before.

### Letting someone else connect

On the server's web page, open one of your computers and add the email of the person's account
on the same server under **Shared with**. Their Kessl then lists that computer under
**Shared with you**.

Each time they connect, a question appears on your computer's screen with their name, email
and computer. Only **Yes** lets them in. **No**, closing the question, or no answer within 30
seconds refuses them. Nobody is there to answer when the screen is locked, or when nobody is
signed in (the Kessl service at the sign-in screen), so they are refused then too. Your own
computers never get the question.

- **Remove** takes them off the list: they can no longer connect. A session already started goes
  on until it ends.
- Hosts must run this version of Kessl or a later one. Older versions cannot ask, so the server
  sends them only their own account's computers. Linux hosts cannot ask yet either.

### Organisations

To share computers with a team, create an organisation under **Organisations** on the server's
web page: you become its owner. Add people by the email of their account, as an **Owner** or a
**Member**. Then open each computer to share and pick the organisation under **Shared with**.
Every member shares their own computers this way: nobody else can share yours.

- **Owners** connect to the organisation's computers without the question, as if they were
  their own. They also add and remove members, change roles, rename and delete the
  organisation. Share a computer only with an organisation whose owners you trust.
- **Members** connect after someone at the screen accepts, as above.
- Leaving an organisation, or being removed from it, unshares your computers from it.
- An organisation keeps at least one owner: make someone else owner before you leave, or
  delete it.
- Server administrators can manage every organisation.

### One-time code

To let someone on the same network in once, with no account and no link to send: in the **Local
network** tab, click **Get a code** (or run `kessl-cli host --code`). Read the code out, such as
`7KQ2-M9XD-4T`. They type it in Kessl: the desktop app's **Local network** tab, **Connect with a
code** on the Android TV app, or `kessl-cli connect --code 7KQ2-M9XD-4T`. Kessl finds the
computer that has this code on the network and connects to it. **Whoever has the code can see
and control the computer**.

- A code works **once**, within **10 minutes**, and only on the computer's local network (the
  same subnet). The case and the dashes do not matter.
- **Cancel** revokes it. A session it let in goes on until it ends.
- The computer answers on the network (UDP 9419) only while a code is waiting, so nobody can
  find it otherwise, unless you [show it](#computers-on-this-network). If it was not hosting, Kessl hosts just for the code, and stops once the
  code is used or expired and the guest has left.
- With the Kessl service installed, the code comes from the service, so the guest can reach the
  sign-in screen too. Only the user at the computer's screen gets one (`kessl-cli service code`
  from that session).
- Nothing is saved on the guest's side: to connect again, they need a new code.

### Computers on this network

The **Local network** tab (and the home screen of the Android TV app) lists the computers that
show themselves on your network. A computer does so only if its user turns on **Show this
computer on the network**, at the bottom of the same tab (or runs `kessl-cli host --visible`), or
while it has a one-time code waiting. Off by default.

- The others see its name and its address, nothing else. They cannot connect with that alone:
  **Connect** asks for the computer's [one-time code](#one-time-code).
- Kessl hosts while the computer is shown, so Kessl has to be running. With the Kessl service
  installed, the service does it.
- Only the same subnet sees it, over IPv4.

### Share link

Off by default. In the **Local network** tab, click **Enable local hosting** and confirm (or run
`kessl-cli host --share-link`). The full link shows under **Copy the link**, such as
`kessl://192.168.1.20:9420/?k=…&fp=…`. It holds an access token and the host's certificate
fingerprint: **anyone holding it can see and control the computer**, so treat it like a
password. Clicking it (in a chat, an email) opens Kessl and connects.

- The link points straight at the host, never through a server. It works on the local network;
  across the internet, the host's router must forward **UDP 9420** to it.
- **Disable local hosting** stops the link, and ends the sessions it let in. Enabling it again
  makes a new link: links given before stay refused. Local hosting is off each time Kessl
  starts.
- From the command line, `kessl-cli host --new-token` revokes the links given so far.
- Links through a server (`…&r=…&s=…`), and the web links to them, from versions before this
  one, are refused.

## Unattended access

To reach a computer while nobody is in front of it, use one of these. Both let your computers
in, never a link. Other accounts need someone at the screen to accept them.

| Option | Starts | Reaches the sign-in screen, UAC prompts and admin windows |
|---|---|---|
| **Start Kessl when I sign in to Windows** (Settings) with **Host when Kessl starts** (Remote access) | when you sign in | No: Kessl runs as you |
| **Host from Windows startup (Kessl service)** (Settings) | when Windows starts | Yes, and Ctrl+Alt+Del |

### The Kessl service

The service option (Windows asks for administrator rights), or `kessl-cli service install`,
installs the **Kessl service**. It shares the computer from Windows startup, before anyone
signs in, so guests can also use the sign-in screen, UAC prompts, elevated windows and
Ctrl+Alt+Del.

- It uses the host identity and the server account of the user who installs it: the computer
  stays the same one in the account. It takes no link, unless installed with `kessl-cli service
  install --share-link` (at the sign-in screen too).
- When another user signs in, or someone signs out, the service follows the screen; guests
  then reconnect. Signing in at the sign-in screen keeps the connection.
- Files are exchanged as the user signed in at the screen, never as the system account. At the
  sign-in screen, nobody is signed in yet, so files wait until someone does.
- `kessl-cli service status` shows whether it runs and who is connected;
  `kessl-cli service uninstall` removes it.

## During a session

Each window shows one display of the host. The small button at the top of the window (drag it
anywhere) opens the menu:

| Entry | Shortcut |
|---|---|
| Displays: show another host display here, or open it in a new window | |
| Video: the most bitrate, and what the network allows now | |
| Fullscreen | Ctrl+Alt+Enter |
| Immersive mode (see below) | Ctrl+Shift+I |
| Metrics: fps, bitrate, latency (encode + network + decode) and graphs | |
| Hide this button (the shortcut still opens the menu) | Ctrl+Shift+M |
| Sound: mute the host here, or play it again | |
| Record this window / Stop recording | |
| Send files… / Get files from the host… | |
| Control: who has the keyboard and mouse (with several guests) | |
| Send Ctrl+Alt+Del | Ctrl+Alt+End |
| Release mouse & keyboard | Ctrl+Shift+Alt+Z |
| Disconnect | Ctrl+Alt+` (the key under Esc) |

These shortcuts never reach the host. Closing a window stops that display; closing the last
one ends the session.

**Several monitors.** The host follows its monitors while it shares: one plugged in later
appears in **Displays**, one unplugged waits in its window until it comes back, and a new
resolution or arrangement is picked up without reconnecting. On your side, each window opens on
a monitor of its own while there are enough; in fullscreen, a window beyond that stays a window.

**Sound.** The host sends what it plays (its default output device). A guest connected to its
own computer does not play the sound again, to avoid an echo. **Sound** in the menu mutes it on
your side only.

## Keyboard, mouse and gamepads

While a session window has focus, the keyboard and the mouse go to the host. The host's
pointer is drawn locally, so pointing feels instant. When a program on the host hides the
pointer (most games), Kessl locks the mouse in the window and sends raw movement.

- **Ctrl+Shift+Alt+Z** gives the keyboard and mouse back to your computer; click the picture to
  take control again.
- System shortcuts (Windows key, Alt+Tab, Ctrl+Esc, Ctrl+Shift+Esc…) act on your own computer,
  unless **immersive mode** (Ctrl+Shift+I) is on. Alt+F4 always goes to the host.
- **Clipboard**: text and formatted text are shared both ways, transferred when you paste.
- **Gamepads**: Xbox controllers and compatibles become virtual controllers on the host, with
  vibration. The host needs the free **ViGEmBus** driver: Kessl's installer offers it on its last
  page, and so does the **Local network** tab while it is missing (**Install**). With the zip,
  [download it](https://github.com/nefarius/ViGEmBus/releases). Each guest gets its own controllers
  (up to 4). Uninstalling Kessl asks whether to remove the driver too: say no if other programs
  (Sunshine, DS4Windows…) may use it.

Without the [service](#the-kessl-service), Windows keeps a host's input out of UAC prompts and
administrator windows, and ignores Ctrl+Alt+Del.

## Several guests

Several people can connect to the same host at once (teaching, pair work, couch co-op). One of
them has the keyboard and mouse at a time. A guest takes over by clicking, typing or scrolling
once the one in control has been still for 2 seconds; moving the mouse alone takes nothing, so
watching never steals control. Everyone is told who has control. Gamepads are not shared this
way: each guest keeps their own.

## Files and recording

**Files.** **Send files…** in the menu, or files dropped on the session window, go to the
host's `Downloads\Kessl` folder. **Get files from the host…** opens a file picker on the host's
screen; the chosen files come to your `Downloads\Kessl`. Files never replace an existing file
(`name (2).ext`…). Folders are not sent: zip them first.

**Recording.** **Record this window** saves what the window shows to
`Videos\Kessl\<host> <date>.mp4`, exactly as the host sent it (no re-encoding, no extra load).
A red **REC** mark shows while it records. Sound is not recorded.

## Quality and network

The host fits the video to the network of each guest: on congestion it lowers the bitrate,
then raises it again, up to the most set under **Settings** (20 Mbit/s by default). When the
network cannot keep up, it skips frames rather than letting latency build up. The menu shows
"X of Y Mbit/s". Untick **Lower the bitrate when the network is slow** to always send the most.

The **Metrics** entry of the menu shows the frame rate, the bitrate and the latency, split
into encoding, network and decoding.

**Video encoders.** NVIDIA GPUs are used directly through NVENC (driver 471.41 or newer).
Intel and AMD GPUs use their Windows (Media Foundation) hardware encoders.

**Computers without a monitor, and virtual machines.** A GPU without a screen has nothing to
capture. Give it a display: a virtual display driver (such as
[Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver)) or an
HDMI/DisplayPort dummy plug, and make it the main display. Without one, Kessl still captures
the VM's emulated display, at a lower resolution.

## Updates

Kessl looks for a new version when it starts and twice a day; **Check for updates** (Settings,
under **Updates**) looks now. Installed with the `.msi`, the launcher then shows **Update**: it
downloads the new installer, checks it, and installs it (Windows asks for administrator
rights). Kessl restarts and goes on sharing if it was. Kessl run from the `.zip` shows
**Download** instead, which opens the release's page.

**Channel** (Settings, under **Updates**, or `kessl-cli update --channel`):

- **Stable**, the default: the releases.
- **Canary**: the pre-releases too, as soon as they are out. They bring changes sooner but are
  less tested.

Kessl only offers a newer version. Back on **Stable** from a pre-release, you keep it until a
release is newer (the pre-releases of 0.3.0 come before 0.3.0).

The Kessl service installs updates by itself, so a computer reached unattended stays up to date.
It uses the channel of the user who installed it. Settings shows when that channel differs from
yours: **Use Canary for the service too** changes it (Windows asks for administrator rights), as
does `kessl-cli service channel canary` in an administrator terminal.

## Privacy: crash and connection reports

Reports are **off until you turn them on**. Kessl asks once, at its first start; change your
mind at any time with **Send crash and connection reports** at the bottom of the launcher, or
`kessl-cli reports on|off`.

With reports on:

- Crashes and errors go to Kessl's developers, with the last lines of the log (email addresses
  removed), the version, the computer's name and the app's id. Nothing is sent while all goes
  well.
- When connecting through a server, the server learns how the connection went (direct,
  relayed or failed, how long it took).
- When a session ends, the server learns how it ran: round trip, latency, bitrate, frames shown
  and lost. Nothing you see or type is ever sent.

With reports off, the server only sees what it needs to connect your computers (their
addresses, which computer is opened, relay use). A server open to the public may also have to
keep, by law, when and from which address you used it: its **Privacy** page says so. After a crash, a crash dump stays on the
computer (`%LOCALAPPDATA%\kessl\crashes`, the last 5): you can send it by hand.

## Troubleshooting

- **Logs.** The launcher writes to `%LOCALAPPDATA%\kessl\kessl.log`; a command started without a
  terminal writes to `%LOCALAPPDATA%\kessl\kessl-<command>.log`. The service writes to
  `%ProgramFiles%\Kessl\service\` (administrators only).
- **"No computer on this network has this code".** Check the code; it works once, for 10
  minutes. Both computers must be on the same network, and not on a guest Wi-Fi that keeps
  devices apart. A VPN on either computer can take the probe elsewhere.
- **Cannot connect with a link.** The host must accept its share link (**Accept the share
  link**). Across the internet, sign in to the same server on both computers instead (then
  nothing needs forwarding), or forward UDP 9420 to the host.
- **"This account shares 1 computer at a time".** The server limits your account: stop sharing
  on the other computer (it is named), or ask the server's administrator for more. A computer
  that went away without stopping counts for about a minute more.
- **"This account is banned".** The server's administrator banned the account, for the reason
  shown: the account and its computers are disconnected. Ask them if you think it is a mistake.
- **"Your account has 1 relayed connection at a time".** These two computers found no direct
  path, and your account's relayed connection is in use: end the other session (it stops
  counting 3 seconds after), or ask the server's administrator.
- **Windows Firewall.** Windows asks to allow Kessl the first time it shares; the installer and
  the service add the rule themselves.
- **Gamepads do nothing on the host.** The host needs the ViGEmBus driver: on it, open the
  **Local network** tab and click **Install**, then plug the gamepad again. The guest says "Gamepad
  ignored" when the driver is missing.
- **No sound.** Update Kessl on the host: before 0.3.0-canary.2, hosts sent sound that no guest
  could play.
- **Testing on one computer.** With host and guest on the same machine, connect with
  `kessl-cli connect --no-input`, or both sides fight over the mouse and the clipboard.
- **Still stuck?** Open an issue on [GitHub](https://github.com/atalier/kessl/issues) with the
  log.
