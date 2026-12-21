//! HTML pages (server-rendered, no script: the Content-Security-Policy forbids it).

use crate::auth::Session;
use crate::db::{
    AllowedUser, Attempt, AttemptStats, Computer, DeviceLogin, Member, Organisation, OrganisationSummary, Role, SessionReportRow,
    SessionStats, SharedComputer, User,
};
use crate::downloads::Download;
use kessl_proto::server::{QualityPoint, SessionReport, Summary};
use chrono::{DateTime, Utc};
use maud::{DOCTYPE, Markup, html};

fn date(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn page(title: &str, session: Option<&Session>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · Kessl" }
                link rel="stylesheet" href=(crate::web::stylesheet_url());
            }
            body {
                @if let Some(s) = session {
                    header.topbar {
                        a.brand href="/" { "Kessl" }
                        nav {
                            a href="/" { "Computers" }
                            a href="/organisations" { "Organisations" }
                            @if s.user.is_admin {
                                a href="/admin/users" { "Users" }
                                a href="/admin/connections" { "Connections" }
                                a href="/admin/sessions" { "Sessions" }
                            }
                            a href="/account" { "Account" }
                        }
                        div.who {
                            span { (s.user.name) }
                            form method="post" action="/logout" {
                                input type="hidden" name="csrf" value=(s.csrf);
                                button.link type="submit" { "Sign out" }
                            }
                        }
                    }
                }
                main { (body) }
                // AGPL section 13: users of the server can get its source
                footer.version {
                    "Kessl server " (crate::VERSION) " · "
                    a href="https://github.com/atalier/kessl" { "Source code" } " (AGPL-3.0)"
                }
            }
        }
    }
}

fn notice(ok: Option<&str>, error: Option<&str>) -> Markup {
    html! {
        @if let Some(m) = ok { p.notice.ok { (m) } }
        @if let Some(m) = error { p.notice.error { (m) } }
    }
}

fn csrf(s: &Session) -> Markup {
    html! { input type="hidden" name="csrf" value=(s.csrf); }
}

fn sign_in_methods(u: &User) -> &'static str {
    match (u.password_hash.is_some(), u.oidc_subject.is_some()) {
        (true, true) => "Password, single sign-on",
        (true, false) => "Password",
        (false, true) => "Single sign-on",
        (false, false) => "None",
    }
}

/// Where an old web link to a share link through this server leads: links through a server
/// are no longer accepted; how to connect instead, and the app.
pub fn join(downloads: &[Download]) -> Markup {
    page(
        "Link no longer accepted",
        None,
        html! {
            div.auth {
                h1 { "This link no longer works" }
                p { "To keep computers safe, Kessl no longer lets anyone holding a link connect through this server. Only accounts do." }
                p.muted { "If this is your computer: sign Kessl in to this server with your account, on both computers. Otherwise, ask the computer's owner how they want to let you in." }
                @for d in downloads {
                    div.download {
                        a.button href=(d.url()) { "Download " (d.name) }
                        span.muted { (megabytes(d.content.len() as i64)) }
                    }
                }
            }
        },
    )
}

pub fn error(title: &str, message: &str) -> Markup {
    page(
        title,
        None,
        html! {
            div.auth {
                h1 { (title) }
                p { (message) }
                p { a href="/" { "Back to Kessl" } }
            }
        },
    )
}

pub fn login(sso: Option<&str>, error: Option<&str>, email: &str, next: &str) -> Markup {
    let sso_url = match next {
        "" | "/" => "/login/sso".to_string(),
        n => format!("/login/sso?next={}", url::form_urlencoded::byte_serialize(n.as_bytes()).collect::<String>()),
    };
    page(
        "Sign in",
        None,
        html! {
            div.auth {
                h1 { "Kessl" }
                p.muted { "Sign in to manage your computers." }
                (notice(None, error))
                @if let Some(label) = sso {
                    a.button.primary.wide href=(sso_url) { "Sign in with " (label) }
                    p.or { span { "or with a password" } }
                }
                form.stack method="post" action="/login" {
                    input type="hidden" name="next" value=(next);
                    label { "Email" input type="email" name="email" value=(email) required autofocus[sso.is_none()] autocomplete="username"; }
                    label { "Password" input type="password" name="password" required autocomplete="current-password"; }
                    @if sso.is_some() { button type="submit" { "Sign in" } } @else { button.primary type="submit" { "Sign in" } }
                }
            }
        },
    )
}

fn ago(t: &Option<DateTime<Utc>>) -> String {
    let Some(t) = t else { return "never".into() };
    let s = (Utc::now() - *t).num_seconds().max(0);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => date(t),
    }
}

/// The app, on the home page.
pub struct AppDownloads<'a> {
    pub files: &'a [Download],
    /// The address to sign in to this server with, in the app.
    pub server_url: &'a str,
}

fn app_downloads(s: &Session, app: &AppDownloads) -> Markup {
    html! {
        @if !app.files.is_empty() {
            h2 { "Get the app" }
            div.card {
                @for d in app.files {
                    div.download {
                        a.button.primary href=(d.url()) { "Download " (d.name) }
                        span.muted { (megabytes(d.content.len() as i64)) }
                    }
                    p.muted.small.hash { "SHA-256 " code { (d.sha256) } }
                }
                p.muted {
                    "Start " code { "kessl.exe" } ". To reach your computers from it, sign in to this server in the \
                     app (Account, then Sign in) with the address " code { (app.server_url) } "."
                }
                p.muted { "Windows may say it protected your PC, as the app is not signed: choose More info, then Run anyway." }
                p.muted { "The link works without signing in: you can send it to someone you trust." }
            }
        } @else if s.user.is_admin {
            p.muted {
                "No app to download here (only administrators see this): the server image of a release holds it, or \
                 set KESSL_DOWNLOADS_DIR (see the server's README)."
            }
        }
    }
}

pub fn dashboard(
    s: &Session,
    computers: &[Computer],
    shared: &[SharedComputer],
    online: impl Fn(i64) -> bool,
    app: &AppDownloads,
    ok: Option<&str>,
) -> Markup {
    page(
        "Computers",
        Some(s),
        html! {
            h1 { "Your computers" }
            (notice(ok, None))
            @if computers.is_empty() {
                div.card.empty {
                    p { "No computer yet." }
                    p.muted { "Sign in to this server in the Kessl app (Account, then Sign in): the computer appears here." }
                }
            } @else {
                div.card.flush {
                    table {
                        thead { tr { th { "Name" } th { "Status" } th { "Last seen" } th { "Signed in" } th {} } }
                        tbody {
                            @for c in computers {
                                tr {
                                    td {
                                        @if c.can_host { a href=(format!("/computers/{}", c.id)) { (c.name) } }
                                        @else { (c.name) }
                                    }
                                    td {
                                        @if !c.can_host { span.muted { "TV / phone (connects only)" } }
                                        @else if online(c.id) { span.badge.ok { "Shared" } } @else { span.muted { "Offline" } }
                                    }
                                    td.muted { (ago(&c.last_seen_at)) }
                                    td.muted { (date(&c.created_at)) }
                                    td.actions {
                                        form method="post" action=(format!("/computers/{}/signout", c.id)) {
                                            (csrf(s))
                                            button.link type="submit" { "Sign out" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                p.muted {
                    "Open a computer to choose who it is shared with. Signing a computer out stops its app from \
                     reaching your account until it signs in again."
                }
            }
            @if !shared.is_empty() {
                h2 { "Shared with you" }
                div.card.flush {
                    table {
                        thead { tr { th { "Name" } th { "Owner" } th { "Status" } th { "Last seen" } } }
                        tbody {
                            @for c in shared {
                                tr {
                                    td { (c.computer.name) }
                                    td { (c.owner_name) " " span.muted { (c.owner_email) } }
                                    td {
                                        @if online(c.computer.id) { span.badge.ok { "Shared" } } @else { span.muted { "Offline" } }
                                    }
                                    td.muted { (ago(&c.computer.last_seen_at)) }
                                }
                            }
                        }
                    }
                }
                p.muted {
                    "Connect from the Kessl app: the person at the computer's screen accepts each session, unless you \
                     own an organisation it is shared with."
                }
            }
            (app_downloads(s, app))
        },
    )
}

/// What the page of one of the user's computers shows.
pub struct ComputerPage<'a> {
    pub computer: &'a Computer,
    pub online: bool,
    pub people: &'a [AllowedUser],
    /// The organisations it is shared with.
    pub organisations: &'a [Organisation],
    /// The user's other organisations: it can be shared with them.
    pub choices: &'a [OrganisationSummary],
}

/// One of the user's computers and who it is shared with.
pub fn computer(s: &Session, v: &ComputerPage, ok: Option<&str>, error: Option<&str>, email: &str) -> Markup {
    let c = v.computer;
    let base = format!("/computers/{}", c.id);
    page(
        &c.name,
        Some(s),
        html! {
            p.crumbs { a href="/" { "Computers" } " / " (c.name) }
            h1 { (c.name) }
            (notice(ok, error))
            div.card {
                dl.facts {
                    dt { "Status" } dd { @if v.online { span.badge.ok { "Shared" } } @else { span.muted { "Offline" } } }
                    dt { "Last seen" } dd { (ago(&c.last_seen_at)) }
                    dt { "Signed in" } dd { (date(&c.created_at)) }
                }
            }
            div.card {
                h2 { "Shared with" }
                p.muted {
                    "They connect from their own account. Someone at the screen accepts each session, except for an \
                     organisation's owners."
                }
                @if v.people.is_empty() && v.organisations.is_empty() {
                    p { "Nobody." }
                }
                @if !v.people.is_empty() {
                    table {
                        thead { tr { th { "Name" } th { "Email" } th { "Added" } th {} } }
                        tbody {
                            @for p in v.people {
                                tr {
                                    td { (p.name) }
                                    td { (p.email) }
                                    td.muted { (date(&p.added_at)) }
                                    td.actions {
                                        form method="post" action=(format!("{base}/people/{}/remove", p.user_id)) {
                                            (csrf(s))
                                            button.link type="submit" { "Remove" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if !v.organisations.is_empty() {
                    table {
                        thead { tr { th { "Organisation" } th {} } }
                        tbody {
                            @for o in v.organisations {
                                tr {
                                    td { a href=(format!("/organisations/{}", o.id)) { (o.name) } }
                                    td.actions {
                                        form method="post" action=(format!("{base}/organisations/{}/remove", o.id)) {
                                            (csrf(s))
                                            button.link type="submit" { "Remove" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if !v.people.is_empty() || !v.organisations.is_empty() {
                    p.muted { "Removing someone does not end a session already started." }
                }
                form.stack method="post" action=(format!("{base}/people")) {
                    (csrf(s))
                    label { "Email of their account on this server" input type="email" name="email" value=(email) required; }
                    button.primary type="submit" { "Let them connect" }
                }
                @if !v.choices.is_empty() {
                    form.stack method="post" action=(format!("{base}/organisations")) {
                        (csrf(s))
                        label {
                            "Organisation"
                            select name="organisation" {
                                @for o in v.choices { option value=(o.id) { (o.name) } }
                            }
                        }
                        button type="submit" { "Share with it" }
                    }
                }
            }
        },
    )
}

fn role_name(role: Option<Role>) -> &'static str {
    match role {
        Some(Role::Owner) => "Owner",
        Some(Role::Member) => "Member",
        None => "—",
    }
}

/// The user's organisations (every one, for administrators), and creating one.
pub fn organisations(s: &Session, list: &[OrganisationSummary], ok: Option<&str>, error: Option<&str>, name: &str) -> Markup {
    page(
        "Organisations",
        Some(s),
        html! {
            h1 { "Organisations" }
            (notice(ok, error))
            @if list.is_empty() {
                p.muted { "You are in no organisation." }
            } @else {
                div.card.flush {
                    table {
                        thead { tr { th { "Name" } th { "Your role" } th { "Members" } th { "Computers" } } }
                        tbody {
                            @for o in list {
                                tr {
                                    td { a href=(format!("/organisations/{}", o.id)) { (o.name) } }
                                    td { (role_name(o.role())) }
                                    td { (o.members) }
                                    td { (o.computers) }
                                }
                            }
                        }
                    }
                }
            }
            div.card {
                h2 { "Create an organisation" }
                p.muted { "You become its owner. Owners add people and connect to its computers without asking." }
                form.stack method="post" action="/organisations" {
                    (csrf(s))
                    label { "Name" input type="text" name="name" value=(name) required maxlength="100"; }
                    button.primary type="submit" { "Create" }
                }
            }
        },
    )
}

/// What an organisation's page shows.
pub struct OrganisationPage<'a> {
    pub organisation: &'a Organisation,
    /// The user's role (None: an administrator who is not a member).
    pub role: Option<Role>,
    /// An owner, or an administrator.
    pub manage: bool,
    pub members: &'a [Member],
    pub computers: &'a [SharedComputer],
}

pub fn organisation(
    s: &Session,
    v: &OrganisationPage,
    online: impl Fn(i64) -> bool,
    ok: Option<&str>,
    error: Option<&str>,
    email: &str,
) -> Markup {
    let o = v.organisation;
    let base = format!("/organisations/{}", o.id);
    page(
        &o.name,
        Some(s),
        html! {
            p.crumbs { a href="/organisations" { "Organisations" } " / " (o.name) }
            h1 { (o.name) }
            (notice(ok, error))
            div.card {
                h2 { "Members" }
                p.muted { "Owners manage the organisation and connect without asking. Members wait for someone at the screen to accept." }
                table {
                    thead { tr { th { "Name" } th { "Email" } th { "Role" } th { "Added" } @if v.manage { th {} } } }
                    tbody {
                        @for m in v.members {
                            tr {
                                td { (m.name) @if m.user_id == s.user.id { " " span.muted { "(you)" } } }
                                td { (m.email) }
                                td { (role_name(Some(m.role()))) }
                                td.muted { (date(&m.added_at)) }
                                @if v.manage {
                                    td.actions {
                                        form method="post" action=(format!("{base}/members/{}/role", m.user_id)) {
                                            (csrf(s))
                                            @if m.role() == Role::Owner {
                                                input type="hidden" name="role" value="member";
                                                button.link type="submit" { "Make member" }
                                            } @else {
                                                input type="hidden" name="role" value="owner";
                                                button.link type="submit" { "Make owner" }
                                            }
                                        }
                                        @if m.user_id != s.user.id {
                                            form method="post" action=(format!("{base}/members/{}/remove", m.user_id)) {
                                                (csrf(s))
                                                button.link type="submit" { "Remove" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if v.manage {
                    form.grid method="post" action=(format!("{base}/members")) {
                        (csrf(s))
                        label { "Email of their account on this server" input type="email" name="email" value=(email) required; }
                        label {
                            "Role"
                            select name="role" {
                                option value="member" selected { "Member" }
                                option value="owner" { "Owner" }
                            }
                        }
                        div { button.primary type="submit" { "Add" } }
                    }
                }
            }
            div.card {
                h2 { "Computers" }
                p.muted { "Each member shares their own computers from the computer's page." }
                @if v.computers.is_empty() {
                    p { "None yet." }
                } @else {
                    table {
                        thead { tr { th { "Name" } th { "Owner" } th { "Status" } } }
                        tbody {
                            @for c in v.computers {
                                tr {
                                    td { (c.computer.name) }
                                    td { (c.owner_name) " " span.muted { (c.owner_email) } }
                                    td {
                                        @if online(c.computer.id) { span.badge.ok { "Shared" } } @else { span.muted { "Offline" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if v.manage {
                div.card {
                    h2 { "Name" }
                    form.stack method="post" action=(format!("{base}/rename")) {
                        (csrf(s))
                        label { "Name" input type="text" name="name" value=(o.name) required maxlength="100"; }
                        button type="submit" { "Rename" }
                    }
                }
            }
            @if v.role.is_some() {
                div.card {
                    h2 { "Leave" }
                    p.muted { "Your computers are no longer shared with it." }
                    form method="post" action=(format!("{base}/members/{}/remove", s.user.id)) {
                        (csrf(s))
                        button type="submit" { "Leave " (o.name) }
                    }
                }
            }
            @if v.manage {
                div.card.danger-zone {
                    h2 { "Delete" }
                    form.stack method="post" action=(format!("{base}/delete")) {
                        (csrf(s))
                        label.check { input type="checkbox" name="confirm" required; "Delete " (o.name) " for every member" }
                        button.danger type="submit" { "Delete organisation" }
                    }
                }
            }
        },
    )
}

/// Enter the code an app shows.
pub fn device_enter(s: &Session, error: Option<&str>) -> Markup {
    page(
        "Sign in an app",
        Some(s),
        html! {
            div.auth {
                h1 { "Sign in an app" }
                (notice(None, error))
                p.muted { "Enter the code the Kessl app shows." }
                form.stack method="get" action="/device" {
                    label { "Code" input type="text" name="code" required autofocus autocomplete="off" placeholder="BCDF-GHJK"; }
                    button.primary type="submit" { "Continue" }
                }
            }
        },
    )
}

pub fn device_confirm(s: &Session, login: &DeviceLogin) -> Markup {
    page(
        "Sign in an app",
        Some(s),
        html! {
            div.auth {
                h1 { "Sign in Kessl on " (login.name) "?" }
                div.code { (login.user_code) }
                p { "Check that the Kessl app shows this code, then sign it in as " strong { (s.user.email) } "." }
                p.notice.warn { "Only continue if you started this sign-in yourself, on " (login.name) ". \
                    The app will see your computers and connect to them." }
                form.row method="post" action="/device" {
                    (csrf(s))
                    input type="hidden" name="code" value=(login.user_code);
                    button.primary type="submit" name="action" value="approve" { "Sign in" }
                    button type="submit" name="action" value="deny" { "Cancel" }
                }
            }
        },
    )
}

pub fn device_done(s: &Session, title: &str, message: &str) -> Markup {
    page(
        title,
        Some(s),
        html! {
            div.auth {
                h1 { (title) }
                p { (message) }
                p { a href="/" { "Your computers" } }
            }
        },
    )
}

pub fn account(s: &Session, ok: Option<&str>, error: Option<&str>) -> Markup {
    page(
        "Account",
        Some(s),
        html! {
            h1 { "Account" }
            (notice(ok, error))
            div.card {
                dl.facts {
                    dt { "Name" } dd { (s.user.name) }
                    dt { "Email" } dd { (s.user.email) }
                    dt { "Role" } dd { @if s.user.is_admin { "Administrator" } @else { "User" } }
                    dt { "Sign-in" } dd { (sign_in_methods(&s.user)) }
                }
            }
            div.card {
                h2 { @if s.user.password_hash.is_some() { "Change password" } @else { "Set a password" } }
                form.stack method="post" action="/account/password" {
                    (csrf(s))
                    @if s.user.password_hash.is_some() {
                        label { "Current password" input type="password" name="current" required autocomplete="current-password"; }
                    }
                    label { "New password" input type="password" name="new" required minlength="8" autocomplete="new-password"; }
                    label { "New password again" input type="password" name="confirm" required minlength="8" autocomplete="new-password"; }
                    button.primary type="submit" { "Save password" }
                }
            }
            div.card {
                h2 { "Browsers" }
                p.muted { "Signed in somewhere you no longer use? This signs out every other browser." }
                form method="post" action="/account/signout-others" {
                    (csrf(s))
                    button type="submit" { "Sign out everywhere else" }
                }
            }
        },
    )
}

/// Values of the "add a user" form, kept when it is shown again with an error.
#[derive(Default)]
pub struct NewUserValues<'a> {
    pub email: &'a str,
    pub name: &'a str,
    pub admin: bool,
}

pub fn users(
    s: &Session,
    users: &[User],
    ok: Option<&str>,
    error: Option<&str>,
    form: &NewUserValues,
    sso: bool,
) -> Markup {
    page(
        "Users",
        Some(s),
        html! {
            h1 { "Users" }
            (notice(ok, error))
            div.card.flush {
                table {
                    thead { tr { th { "Name" } th { "Email" } th { "Role" } th { "Sign-in" } th { "Last sign-in" } } }
                    tbody {
                        @for u in users {
                            tr.off[u.disabled] {
                                td { a href=(format!("/admin/users/{}", u.id)) { (u.name) } }
                                td { (u.email) }
                                td {
                                    @if u.is_admin { span.badge.accent { "Admin" } } @else { "User" }
                                    @if u.disabled { " " span.badge.danger { "Disabled" } }
                                }
                                td { (sign_in_methods(u)) }
                                td.muted {
                                    @match &u.last_login_at {
                                        Some(t) => { (date(t)) }
                                        None => { "never" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div.card {
                h2 { "Add a user" }
                form.grid method="post" action="/admin/users" {
                    (csrf(s))
                    label { "Email" input type="email" name="email" value=(form.email) required; }
                    label { "Name" input type="text" name="name" value=(form.name) maxlength="100" placeholder="from the email if empty"; }
                    @if sso {
                        label { "Password" input type="password" name="password" minlength="8" autocomplete="new-password" placeholder="empty: single sign-on only"; }
                    } @else {
                        label { "Password" input type="password" name="password" required minlength="8" autocomplete="new-password"; }
                    }
                    label.check { input type="checkbox" name="admin" checked[form.admin]; "Administrator" }
                    div { button.primary type="submit" { "Add user" } }
                }
            }
        },
    )
}

pub fn user(s: &Session, u: &User, ok: Option<&str>, error: Option<&str>) -> Markup {
    let base = format!("/admin/users/{}", u.id);
    let me = u.id == s.user.id;
    page(
        &u.name,
        Some(s),
        html! {
            p.crumbs { a href="/admin/users" { "Users" } " / " (u.name) }
            h1 { (u.name) }
            (notice(ok, error))
            div.card {
                dl.facts {
                    dt { "Email" } dd { (u.email) }
                    dt { "Sign-in" } dd { (sign_in_methods(u)) }
                    dt { "Created" } dd { (date(&u.created_at)) }
                    dt { "Last sign-in" } dd { @match &u.last_login_at { Some(t) => { (date(t)) } None => { "never" } } }
                }
            }
            div.card {
                h2 { "Profile" }
                form.stack method="post" action=(base) {
                    (csrf(s))
                    label { "Name" input type="text" name="name" value=(u.name) required maxlength="100"; }
                    label.check { input type="checkbox" name="admin" checked[u.is_admin] disabled[me]; "Administrator" }
                    label.check { input type="checkbox" name="disabled" checked[u.disabled] disabled[me]; "Disabled (cannot sign in)" }
                    @if me {
                        // disabled boxes are not submitted: keep the current values
                        input type="hidden" name="admin" value="on";
                        p.muted { "You cannot remove your own administrator rights or disable yourself." }
                    }
                    button.primary type="submit" { "Save" }
                }
            }
            @if u.oidc_subject.is_some() {
                div.card {
                    h2 { "Single sign-on" }
                    p.muted { "Linked to a single sign-on identity. Unlinking lets the next single sign-on with this \
                               email address link again (for instance after a change of provider)." }
                    form method="post" action=(format!("{base}/unlink-sso")) {
                        (csrf(s))
                        button type="submit" { "Unlink" }
                    }
                }
            }
            div.card {
                h2 { "Password" }
                form.stack method="post" action=(format!("{base}/password")) {
                    (csrf(s))
                    label { "New password" input type="password" name="password" required minlength="8" autocomplete="new-password"; }
                    button type="submit" { "Set password" }
                    p.muted { "The user is signed out of every browser." }
                }
            }
            @if !me {
                div.card.danger-zone {
                    h2 { "Delete" }
                    form.stack method="post" action=(format!("{base}/delete")) {
                        (csrf(s))
                        label.check { input type="checkbox" name="confirm" required; "Delete " (u.email) " and everything it owns" }
                        button.danger type="submit" { "Delete user" }
                    }
                }
            }
        },
    )
}

/// Periods of the connections page, in days.
pub const PERIODS: [(i32, &str); 4] = [(1, "24 hours"), (7, "7 days"), (30, "30 days"), (90, "90 days")];

fn megabytes(bytes: i64) -> String {
    match bytes {
        0..1_000_000 => format!("{:.2} MB", bytes as f64 / 1e6),
        1_000_000..1_000_000_000 => format!("{:.0} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

fn millis(ms: Option<f64>) -> String {
    ms.map(|ms| format!("{ms:.0} ms")).unwrap_or_default()
}

/// A row of the summary: (label, explanation, badge class).
fn result_label(outcome: &str, path: Option<&str>) -> (&'static str, &'static str, &'static str) {
    match (outcome, path) {
        ("direct", Some("internet")) => ("Direct, over the internet", "hole punching worked", "ok"),
        ("direct", _) => ("Direct, local network", "a local address of the host", "ok"),
        ("relayed", _) => ("Relayed", "no direct path: through the server", "accent"),
        ("failed", _) => ("Failed", "the guest gave up (see the errors below)", "danger"),
        ("refused", _) => ("Refused", "the computer was not shared", "danger"),
        _ => ("No report", "reports off in the app (its user's choice), an older app, or it quit", ""),
    }
}

/// What an app's addresses tell about its NAT: no NAT (its public address is its own), or
/// whether the NAT kept its port (endpoint-independent mapping is likely: hole punching
/// works) or changed it (symmetric NAT: it rarely does).
fn nat(public: Option<&str>, candidates: &[String]) -> &'static str {
    let Some(public) = public.and_then(|p| p.parse::<std::net::SocketAddr>().ok()) else { return "" };
    let local: Vec<std::net::SocketAddr> =
        candidates.iter().filter_map(|c| c.parse().ok()).filter(|c| *c != public).collect();
    if local.is_empty() || local.iter().any(|l| l.ip() == public.ip()) {
        "no NAT"
    } else if local.iter().any(|l| l.port() == public.port()) {
        "NAT, port kept"
    } else {
        "NAT, port changed"
    }
}

fn path(a: &Attempt) -> String {
    match a.outcome.as_deref() {
        Some("direct") if a.remote.is_some() && a.remote == a.host_public => "internet".into(),
        Some("direct") => "local network".into(),
        _ => match a.relay_port {
            Some(port) => format!("relay :{port}"),
            None => String::new(),
        },
    }
}

/// The relay's view of a session: who bound to the port, what went through.
fn relay_facts(a: &Attempt) -> Option<String> {
    a.relay_port?;
    let Some(bytes) = a.relay_bytes else { return Some("relay open".into()) };
    let bound = match (a.relay_host_bound, a.relay_guest_bound) {
        (Some(true), Some(true)) => "both sides bound",
        (Some(false), Some(true)) => "the host never bound",
        (Some(true), Some(false)) => "the guest never bound",
        _ => "neither side bound",
    };
    Some(format!("{bound}, {} in {:.0} s", megabytes(bytes), a.relay_seconds.unwrap_or(0.0)))
}

pub fn connections(s: &Session, days: i32, stats: &[AttemptStats], recent: &[Attempt]) -> Markup {
    let total: i64 = stats.iter().map(|r| r.attempts).sum();
    let share = |n: i64| if total > 0 { format!("{:.0} %", n as f64 * 100.0 / total as f64) } else { String::new() };
    page(
        "Connections",
        Some(s),
        html! {
            h1 { "Connections" }
            p.muted {
                "Connections between computers through this server, as the apps report them (kept "
                (crate::db::ATTEMPTS_KEPT_DAYS) " days). Links shared directly do not go through the server."
            }
            p.period {
                @for (d, label) in PERIODS {
                    @if d == days { strong { (label) } } @else { a href=(format!("/admin/connections?days={d}")) { (label) } }
                }
            }
            div.card.flush.scroll {
                table {
                    thead { tr { th { "Result" } th { "Attempts" } th { "Share" } th { "Median time" } th { "90th percentile" } th { "Relayed" } } }
                    tbody {
                        @if stats.is_empty() {
                            tr { td.muted colspan="6" { "No connection in this period." } }
                        }
                        @for r in stats {
                            @let (label, why, badge) = result_label(&r.outcome, r.path.as_deref());
                            tr {
                                td { span class=(format!("badge {badge}")) { (label) } " " span.muted.small { (why) } }
                                td { (r.attempts) }
                                td { (share(r.attempts)) }
                                td { (millis(r.median_ms)) }
                                td { (millis(r.p90_ms)) }
                                td { @if let Some(b) = r.relay_bytes.filter(|b| *b > 0) { (megabytes(b)) } }
                            }
                        }
                    }
                }
            }
            h2 { "Latest attempts" }
            div.card.flush.scroll {
                table {
                    thead { tr { th { "When" } th { "Account" } th { "Guest → host" } th { "Result" } th { "Time" } th { "Path" } th { "NAT (guest / host)" } th { "Details" } } }
                    tbody {
                        @if recent.is_empty() {
                            tr { td.muted colspan="8" { "No connection yet." } }
                        }
                        @for a in recent {
                            @let (label, _, badge) = result_label(a.outcome.as_deref().unwrap_or("unknown"), Some(path(a).as_str()));
                            tr {
                                td title=(date(&a.started_at)) { (ago(&Some(a.started_at))) }
                                td { (a.user_email) }
                                td {
                                    (a.guest_name) " → " (a.host_name.as_deref().unwrap_or("?"))
                                    br;
                                    span.muted.small {
                                        (a.guest_version.as_deref().unwrap_or("?")) " → " (a.host_version.as_deref().unwrap_or("?"))
                                        @if let Some(session) = a.session { " · session " (session) }
                                    }
                                }
                                td { span class=(format!("badge {badge}")) { (label) } }
                                td { @if let Some(ms) = a.connect_ms { (ms) " ms" } }
                                td { (path(a)) }
                                td {
                                    (nat(Some(&a.guest_public), &a.guest_candidates)) " / " (nat(a.host_public.as_deref(), &a.host_candidates))
                                    br;
                                    span.muted.small { (a.guest_public) " / " (a.host_public.as_deref().unwrap_or("?")) }
                                }
                                td.wrap {
                                    @if let Some(e) = &a.error { (e) }
                                    @if let Some(r) = relay_facts(a) { @if a.error.is_some() { br; } span.muted { (r) } }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

// --- sessions (quality reports) ---

/// "1 h 05 min", "12 min 30 s", "45 s".
fn duration(seconds: f64) -> String {
    let s = seconds.max(0.0).round() as u64;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {:02} s", s / 60, s % 60),
        _ => format!("{} h {:02} min", s / 3600, s % 3600 / 60),
    }
}

/// A figure, or nothing.
fn figure(value: Option<f64>, unit: &str, decimals: usize) -> String {
    value.map(|v| format!("{v:.decimals$} {unit}")).unwrap_or_default()
}

/// Milliseconds: a decimal below 10.
fn ms(v: f32) -> String {
    if v < 10.0 { format!("{v:.1}") } else { format!("{v:.0}") }
}

/// "median / 95th" of a summary.
fn spread(s: &Summary, unit: &str) -> String {
    if *s == Summary::default() { String::new() } else { format!("{} / {} {unit}", ms(s.p50), ms(s.p95)) }
}

fn video(codec: Option<&str>, width: Option<i32>, height: Option<i32>) -> String {
    match (codec, width, height) {
        (Some(c), Some(w), Some(h)) => format!("{c} {w}×{h}"),
        _ => String::new(),
    }
}

/// Losses of a session: frames (the picture froze until a keyframe), and packets missing after
/// error correction.
fn losses(frames: i64, packets: i64, keyframes: i64) -> Markup {
    html! {
        @if frames == 0 && packets == 0 {
            span.muted { "none" }
        } @else {
            (frames) " frames"
            br;
            span.muted.small { (packets) " packets · " (keyframes) " keyframe requests" }
        }
    }
}

pub fn sessions(s: &Session, days: i32, stats: &[SessionStats], recent: &[SessionReportRow]) -> Markup {
    page(
        "Sessions",
        Some(s),
        html! {
            h1 { "Sessions" }
            p.muted {
                "How sessions went, as the guest apps report them when a session ends: only apps whose user turned "
                "reports on (they are off by default). Kept " (crate::db::SESSIONS_KEPT_DAYS) " days. Latency is "
                "estimated: host encode + half the round trip + guest decode (capture and display not included)."
            }
            p.period {
                @for (d, label) in PERIODS {
                    @if d == days { strong { (label) } } @else { a href=(format!("/admin/sessions?days={d}")) { (label) } }
                }
            }
            div.card.flush.scroll {
                table {
                    thead { tr {
                        th { "Path" } th { "Sessions" } th { "Time" } th { "Round trip" } th { "Latency (median / 95th)" }
                        th { "Bitrate" } th { "Frames shown" } th { "With lost frames" } th { "Lost frames per hour" } th { "Errors" }
                    } }
                    tbody {
                        @if stats.is_empty() {
                            tr { td.muted colspan="10" { "No session reported in this period." } }
                        }
                        @for r in stats {
                            tr {
                                td { @if r.relayed { span.badge.accent { "Relayed" } } @else { span.badge.ok { "Direct" } } }
                                td { (r.sessions) }
                                td { (duration(r.hours * 3600.0)) }
                                td { @if let Some(rtt) = r.rtt_p50 { (ms(rtt as f32)) " ms" } }
                                td { @if let (Some(a), Some(b)) = (r.latency_p50, r.latency_p95) { (ms(a as f32)) " / " (ms(b as f32)) " ms" } }
                                td { (figure(r.mbps_p50, "Mbit/s", 1)) }
                                td { (figure(r.fps_p50, "fps", 0)) }
                                td { (format!("{:.0} %", r.lossy as f64 * 100.0 / r.sessions.max(1) as f64)) }
                                td { (figure(r.frames_lost_per_hour, "", 0)) }
                                td { (r.errors) }
                            }
                        }
                    }
                }
            }
            p.muted.small {
                "Medians over the sessions of each session's median (95th: of each session's 95th percentile). "
                "The host only sends frames when its screen changes: a low frame rate can be a still screen."
            }
            h2 { "Latest sessions" }
            div.card.flush.scroll {
                table {
                    thead { tr {
                        th { "When" } th { "Guest → host" } th { "Length" } th { "Video" } th { "Bitrate" }
                        th { "Frames shown" } th { "Round trip" } th { "Latency" } th { "Losses" } th { "End" }
                    } }
                    tbody {
                        @if recent.is_empty() {
                            tr { td.muted colspan="10" { "No session reported yet." } }
                        }
                        @for r in recent {
                            tr {
                                td title=(date(&r.started_at)) { a href=(format!("/admin/sessions/{}", r.id)) { (ago(&Some(r.started_at))) } }
                                td {
                                    (r.guest_name) " → " (r.host_name)
                                    br;
                                    span.muted.small { (r.user_email) " · " (r.app_version) @if r.relayed { " · relayed" } }
                                }
                                td { (duration(r.seconds)) }
                                td { (video(r.codec.as_deref(), r.width, r.height)) }
                                td {
                                    (figure(r.mbps_p50.map(f64::from), "Mbit/s", 1))
                                    br;
                                    span.muted.small { "asked " (format!("{:.0}", r.bitrate_kbps as f64 / 1000.0)) }
                                }
                                td { (figure(r.fps_p50.map(f64::from), "fps", 0)) }
                                td { (ms(r.rtt_p50)) " / " (ms(r.rtt_p95)) " ms" }
                                td { @if let (Some(a), Some(b)) = (r.latency_p50, r.latency_p95) { (ms(a)) " / " (ms(b)) " ms" } }
                                td { (losses(r.frames_lost, r.packets_lost, r.keyframe_requests)) }
                                td.wrap {
                                    @match &r.error {
                                        Some(e) => span.badge.danger title=(e) { "Error" },
                                        None => span.muted { "normal" },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

/// A measure over the session, as an SVG line (or bars, for counts), with its peak.
fn chart(title: &str, unit: &str, report: &SessionReport, value: fn(&QualityPoint) -> f32, bars: bool) -> Markup {
    const W: f32 = 600.0;
    const H: f32 = 100.0;
    let points = &report.timeline;
    let peak = points.iter().map(value).filter(|v| v.is_finite()).fold(0.0f32, f32::max);
    let top = if peak > 0.0 { peak * 1.1 } else { 1.0 };
    let span = (points.last().map_or(0, |p| p.t) + report.step).max(1) as f32;
    let x = |t: f32| t / span * W;
    let y = |v: f32| H - v.clamp(0.0, top) / top * H;
    let line: String = points
        .iter()
        .map(|p| format!("{:.1},{:.1}", x(p.t as f32 + report.step as f32 / 2.0), y(value(p))))
        .collect::<Vec<_>>()
        .join(" ");
    let width = (report.step as f32 / span * W).max(1.5);
    html! {
        div.chart {
            div.chart-title {
                strong { (title) }
                span.muted {
                    @if peak <= 0.0 { " · none" }
                    @else if bars { " · peak " (format!("{peak:.0}")) " " (unit) }
                    @else { " · peak " (format!("{peak:.1}")) " " (unit) }
                }
            }
            svg viewBox=(format!("0 0 {W} {H}")) preserveAspectRatio="none" role="img" aria-label=(title) {
                line.grid x1="0" y1=(H / 2.0) x2=(W) y2=(H / 2.0) {}
                @if bars {
                    @for p in points.iter().filter(|p| value(p) > 0.0) {
                        rect x=(format!("{:.1}", x(p.t as f32))) y=(format!("{:.1}", y(value(p)))) width=(format!("{width:.1}"))
                            height=(format!("{:.1}", H - y(value(p)))) {}
                    }
                } @else if points.len() > 1 {
                    polyline points=(line) {}
                }
            }
            div.axis { span { "0" } span { (duration(span as f64)) } }
        }
    }
}

pub fn session(s: &Session, r: &SessionReportRow, report: &SessionReport, attempt: Option<&Attempt>) -> Markup {
    let title = format!("{} → {}", r.guest_name, r.host_name);
    page(
        &title,
        Some(s),
        html! {
            p.muted { a href="/admin/sessions" { "Sessions" } }
            h1 { (title) }
            div.card {
                dl.facts {
                    dt { "Started" } dd { (date(&r.started_at)) " · " (duration(r.seconds)) }
                    dt { "Account" } dd { (r.user_email) " · app " (r.app_version) }
                    dt { "Path" } dd {
                        @match attempt {
                            Some(a) => {
                                @let (label, _, _) = result_label(a.outcome.as_deref().unwrap_or("unknown"), Some(path(a).as_str()));
                                (label)
                                @if let Some(ms) = a.connect_ms { ", connected in " (ms) " ms" }
                            }
                            None => { @if r.relayed { "Relayed by the server" } @else { "Direct" } }
                        }
                        @if let Some(session) = r.session { span.muted { " · session " (session) } }
                    }
                    @if let Some(a) = attempt {
                        dt { "NAT" } dd {
                            "guest: " (nat(Some(&a.guest_public), &a.guest_candidates))
                            " · host: " (nat(a.host_public.as_deref(), &a.host_candidates))
                        }
                    }
                    dt { "Asked" } dd { (format!("{:.0} Mbit/s", report.bitrate_kbps as f64 / 1000.0)) ", up to " (report.max_fps) " fps" }
                    dt { "Round trip" } dd { (spread(&report.rtt_ms, "ms")) " (median / 95th), max " (ms(report.rtt_ms.max)) " ms" }
                    dt { "Lost packets" } dd { (report.packets_lost) " (missing after error correction)" }
                    dt { "End" } dd {
                        @match &report.error { Some(e) => span.error-text { (e) }, None => "normal" }
                    }
                }
            }
            h2 { "Streams" }
            div.card.flush.scroll {
                table {
                    thead { tr {
                        th { "Display" } th { "Length" } th { "Bitrate" } th { "Frames shown" }
                        th { "Encode" } th { "Decode" } th { "Latency" } th { "Frames" }
                    } }
                    tbody {
                        @for st in &report.streams {
                            tr {
                                td {
                                    "#" (st.display_id)
                                    br;
                                    span.muted.small { (format!("{:?} {}×{} @{}", st.codec, st.width, st.height, st.fps)) }
                                }
                                td { (duration(st.seconds)) }
                                td { (format!("{:.1} / {:.1} Mbit/s", st.mbps.p50, st.mbps.p95)) }
                                td { (format!("{:.0} fps", st.shown_fps.p50)) }
                                td { (spread(&st.encode_ms, "ms")) }
                                td { (spread(&st.decode_ms, "ms")) }
                                td { (spread(&st.latency_ms, "ms")) }
                                td {
                                    (st.frames)
                                    br;
                                    span.muted.small { (st.frames_lost) " lost · " (st.keyframe_requests) " keyframe requests" }
                                }
                            }
                        }
                    }
                }
            }
            p.muted.small { "Median / 95th percentile over the session's seconds (times: seconds with frames only)." }
            h2 { "Over time" }
            div.card {
                (chart("Bitrate", "Mbit/s", report, |p| p.mbps, false))
                (chart("Frames shown", "fps", report, |p| p.fps, false))
                (chart("Round trip", "ms", report, |p| p.rtt_ms, false))
                (chart("Latency (estimated)", "ms", report, |p| p.latency_ms, false))
                (chart("Lost frames", "", report, |p| p.frames_lost as f32, true))
                (chart("Lost packets", "", report, |p| p.packets_lost as f32, true))
                p.muted.small { "One point every " (report.step) " s." }
            }
        },
    )
}
