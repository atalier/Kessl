# Kessl server

The Kessl server holds the user accounts and their web administration, and connects the
Kessl apps of an account across the internet: rendezvous, NAT hole punching, and a relay
when no direct path exists. It is one small static binary (`kessl-server`, a 26 MB Alpine
image) next to Postgres.

| Port | For |
|---|---|
| TCP 8080 | web administration and the apps' API (behind a TLS reverse proxy on the internet) |
| UDP 9421 | rendezvous: apps signed in to the server stay connected here (QUIC) |
| UDP 9422–9471 | relay: one port per relayed session at a time |

## Run it

Requires Docker with Compose.

```
cd deploy
cp .env.example .env      # set POSTGRES_PASSWORD, KESSL_PUBLIC_URL, KESSL_ADMIN_EMAIL
docker compose up -d --build
docker compose logs server   # with no KESSL_ADMIN_PASSWORD: the generated one is here
```

This builds the image from the sources. Every page shows the server's version and, for an
image built this way, the commit only if given (the image gets no repository):
`KESSL_COMMIT=$(git rev-parse HEAD) docker compose up -d --build`. Each release also publishes it as
`ghcr.io/atalier/kessl:<version>` (and `:latest`): to run that instead, remove the `build:`
section of the server in `compose.yaml` and set its `image:` to
`ghcr.io/atalier/kessl:<version>`. The package is private: sign in first with a GitHub token
that can read packages (`docker login ghcr.io -u <user>`).

Open the firewall for UDP 9421 and 9422–9471 as well. Then open `http://<server>:8080` and
sign in as the first administrator:

- **Home** (everyone): your computers, whether they are shared right now, and **Sign out**
  for each (a lost laptop, say). Below, the app to download (see [The app](#the-app)).
- **Users** (administrators): add users, give or take administrator rights, disable an
  account (signs it out at once, its apps too), set a password, delete.
- **Organisations** (everyone): create one, add its members as owners or members; each member
  shares their own computers with it from the computer's page. Administrators see and manage
  every organisation.
- **Account** (everyone): change your password, sign out other browsers.
- **Connections** (administrators): how apps connected over the last 1 to 90 days (direct
  over the internet or the local network, relayed, failed, refused) with the times they
  took, and the latest attempts: each side's NAT behaviour, the addresses tried, the error of
  a failed attempt, and what the relay carried. Attempts are kept 90 days. The result and its
  time come from the guest app, only when its user turned reports on (they are off by
  default); otherwise the attempt shows as "No report".
- **Sessions** (administrators): how sessions ran, as guest apps with reports on send it when
  a session ends: over 1 to 90 days, direct and relayed sessions compared (round trip,
  estimated latency, bitrate, frames shown, losses, errors); the latest sessions; and for
  each, its streams and charts over time (bitrate, frames shown, round trip, latency, lost
  frames and packets), with the connection attempt that opened it. Kept 90 days.

With single sign-on set up, an administrator can add a user without a password: they sign in
with single sign-on only.

### Apps

In the Kessl app, **Sign in** with the server's address (or `kessl login <server>`). The
app shows a code and opens the browser on the server: sign in there (password or single
sign-on), check the code matches, and approve. Neither passwords nor single sign-on happen
in the app, and it never sees them.

Signed in, an app shares its computer through the server while **Share this computer** is on
(or `kessl-cli host`), and lists the account's other computers: **Connect** opens one. Users
only see and reach their own computers.

### The app

The home page offers the files of `/usr/local/share/kessl/downloads` (or
`KESSL_DOWNLOADS_DIR`) for download. The image of each release holds the app of the same
release there (`kessl-<version>-windows-x64.zip`, without the symbols of the GitHub release),
so users get the app that matches the server, and nobody needs access to the GitHub repository.

Only signed-in users see the link, but the link itself works without signing in, so they can
send it to someone. It holds part of the file's SHA-256: it cannot be guessed, and it changes
with each release (an old link answers "out of date").

An image built from the sources (`docker compose up --build`) has no app: the Windows app
cannot be built there. Put the zip in a folder and mount it in `compose.yaml` instead (the
commented `volumes:` lines of the server). The server reads the folder when it starts: after
changing its files, `docker compose restart server`. Files whose names have characters other
than letters, digits, `.`, `-`, `_` and `+` are skipped (the log says so), as are files over
256 MB.

## Configuration

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | `postgres://user:password@host/db` (compose sets it) |
| `KESSL_PUBLIC_URL` | URL browsers reach the server at, port included (default `http://localhost:<KESSL_HTTP_PORT>`); links the server hands out are built from it. `https://…` marks cookies Secure |
| `KESSL_HTTP_PORT` | host port compose publishes the web administration on (default 8080) |
| `KESSL_ADMIN_EMAIL`, `KESSL_ADMIN_PASSWORD` | first administrator, created while there is no user |
| `KESSL_HTTP_BIND` | listen address (default `0.0.0.0:8080`) |
| `KESSL_RENDEZVOUS_HOST` | host name or IP the apps send UDP to (default: the host of `KESSL_PUBLIC_URL`). Set it when the web goes through a proxy on another machine or a CDN |
| `KESSL_RELAY_PORTS` | relay port range (default `9422-9471`), published as is by compose. `off` disables the relay (then remove the relay line from `compose.yaml`'s ports) |
| `KESSL_DOWNLOADS_DIR` | folder of the files the home page offers (default `/usr/local/share/kessl/downloads`, where the image puts the app; see [The app](#the-app)) |
| `KESSL_RENDEZVOUS_BIND` | rendezvous listen address (default `0.0.0.0:9421`) |
| `RUST_LOG` | log level (default `info,sqlx=warn`) |
| `KESSL_OIDC_*` | single sign-on, below |

## Single sign-on (OpenID Connect)

Any OpenID Connect provider works: Microsoft Entra ID, Google, Keycloak, Authentik, Okta,
Dex… Register Kessl there as a web application (confidential client, authorization code
flow) with the redirect URI `<KESSL_PUBLIC_URL>/login/sso/callback`, then set:

| Variable | Meaning |
|---|---|
| `KESSL_OIDC_ISSUER` | issuer URL, e.g. `https://login.microsoftonline.com/<tenant id>/v2.0`, `https://accounts.google.com`, `https://keycloak.example.org/realms/<realm>` |
| `KESSL_OIDC_CLIENT_ID`, `KESSL_OIDC_CLIENT_SECRET` | from the registration |
| `KESSL_OIDC_NAME` | button label: "Sign in with …" |
| `KESSL_OIDC_AUTO_CREATE` | `true`: the first sign-in of someone without an account creates one (not administrator). Default `false`: administrators add users first |
| `KESSL_OIDC_ALLOWED_DOMAINS` | with auto-create: only these email domains, comma-separated |
| `KESSL_OIDC_TRUST_EMAIL` | accept emails not marked verified (below) |

How a single sign-on finds its account:

1. the account already linked to this identity (issuer + subject);
2. else the account with the same email, which gets linked. This is how the first
   administrator (`KESSL_ADMIN_EMAIL`) and users added by administrators sign in;
3. else, with auto-create, a new account.

Matching by email needs an email the provider vouches for (`email_verified`). Some providers
omit that claim; Microsoft Entra ID omits it, and lets users of other tenants set any email.
With such a provider, set `KESSL_OIDC_TRUST_EMAIL=true` only if the provider is restricted to
your own directory (a single-tenant Entra application). Otherwise someone could claim the email
of an existing account and take it over.

On a user's page, **Unlink** detaches the single sign-on identity, for instance after a change
of provider; the next single sign-on with the account's email links again.

## Exposing it

The server speaks plain HTTP. On the internet, put a TLS reverse proxy in front and set
`KESSL_PUBLIC_URL` to its `https://` address. For example with Caddy (automatic
certificates):

```
kessl.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

The UDP ports must reach the server directly, not through the proxy: the apps learn their
public addresses from the packets they send to it.

Run it on Linux. Docker Desktop (Windows, macOS) hides the apps' addresses behind its own
gateway, so hole punching only works on the local network there; the relay still works.

## How apps connect

1. A computer being shared keeps a QUIC connection to the rendezvous (UDP 9421). The server
   sees its public address; the app adds its local addresses.
2. Opening a computer, an app gets the host's addresses and a one-time token; the host gets
   the guest's addresses and the same token. Both send packets to each other at once, which
   opens their NATs (hole punching), and the guest tries every address.
3. With no direct path within 2.5 s (symmetric NATs, strict firewalls), the server opens a
   relay port for the session and both apps send their traffic through it. The relay only
   forwards between the two apps that hold the session's tokens, and sees only encrypted
   packets: the session is encrypted end to end with the host's certificate, whose
   fingerprint the guest checks. A port is released 30 s after its last relayed packet.

Each relayed session takes about its video bitrate (20 Mbit/s by default) in and out of the
server.

## Security

- Single sign-on: authorization code flow with PKCE; the ID token's signature, issuer,
  audience, expiry and nonce are checked.
- Passwords: argon2id. Browser sessions: a random 256-bit token in an HttpOnly, SameSite
  cookie; the database stores only its SHA-256. Sessions last 7 days and end when the
  password changes or the account is disabled.
- Forms carry a per-session CSRF token. Pages forbid scripts, framing and foreign form
  targets (Content-Security-Policy).
- After 10 failed sign-ins within 15 minutes, an account is locked for the rest of the window.
- Apps: each signed-in computer has its own random token, stored hashed. Signing a computer
  out, or disabling or deleting its user, disconnects it at once.
- Rendezvous: TLS 1.3 with a key the server generates once (kept in the database); the apps
  pin its fingerprint, fetched over HTTPS.
- The container runs as an unprivileged user.

## Backups

All state is in Postgres (the `db` volume): `docker compose exec db pg_dump -U kessl kessl > backup.sql`.
