//! The kessl server's API, shared by the server and the app: HTTP JSON under [`API`]
//! (authenticated with `Authorization: Bearer <app token>`).
//!
//! An app signs in with a device authorization flow (RFC 8628 style): it asks for a code
//! ([`LoginStart`] → [`LoginPending`]), the user approves it in a browser where they are signed
//! in (password or single sign-on), and the app polls ([`LoginPoll`]) until it receives its
//! token ([`LoginDone`]). Each signed-in app is a "computer" of the account.

use serde::{Deserialize, Serialize};

pub const API: &str = "/api/v1";
/// The browser page approving an app sign-in, under the server's public URL.
pub const DEVICE_PAGE: &str = "/device";

/// `POST /api/v1/login`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStart {
    /// Random id the app keeps: signing in again on the same computer replaces its entry.
    pub machine_id: String,
    /// Computer name, shown in the browser and the lists.
    pub name: String,
    /// The app can share its computer. TVs and phones cannot (guests only): they are left out
    /// of the computers lists. Missing (apps before 0.2): true.
    #[serde(default = "can_host_default")]
    pub can_host: bool,
}

fn can_host_default() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginPending {
    /// Secret: only the app polls with it.
    pub device_code: String,
    /// Shown by the app and in the browser, to check they match ("BCDF-GHJK").
    pub user_code: String,
    /// Page to open in the browser: `<public URL>/device?code=<user code>`.
    pub verification_url: String,
    pub expires_in: u64,
    /// Seconds between polls.
    pub interval: u64,
}

/// `POST /api/v1/login/poll`: [`LoginDone`], or an [`ApiError`] with
/// [`PENDING`], [`EXPIRED`] or [`DENIED`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginPoll {
    pub device_code: String,
}

pub const PENDING: &str = "authorization_pending";
pub const EXPIRED: &str = "expired_token";
pub const DENIED: &str = "access_denied";
pub const UNAUTHORIZED: &str = "unauthorized";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginDone {
    /// The app's token (secret).
    pub token: String,
    pub computer_id: i64,
    pub user: UserInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    pub email: String,
    pub name: String,
}

/// Body of every error response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

/// `GET /api/v1/me`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    pub computer_id: i64,
    pub computer_name: String,
    pub user: UserInfo,
}

/// `GET /api/v1/computers`: the account's computers, and those other accounts let it connect
/// to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Computers {
    pub computers: Vec<Computer>,
    /// Computers of other accounts shared with this one: through their allow list or an
    /// organisation. The person at their screen accepts each session, unless
    /// [`Computer::co_owner`]. Missing from older servers; older apps ignore it.
    #[serde(default)]
    pub shared: Vec<Computer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Computer {
    pub id: i64,
    pub name: String,
    /// Shared right now: guests can connect.
    pub online: bool,
    /// Unix seconds.
    pub last_seen: Option<i64>,
    /// The computer's account, when it is not the caller's own (see [`Computers::shared`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserInfo>,
    /// A shared computer this account connects to without the question: it owns an
    /// organisation the computer is shared with. Missing (false) from older servers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub co_owner: bool,
    /// Guests connected to it now. Only for the caller's own computers and those it co-owns:
    /// others are not told. Zero from older servers and hosts.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub guests: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

// `POST /api/v1/logout`: forgets the calling app's token (empty answer).

/// `POST /api/v1/sessions` (empty answer): how a session went, sent by the guest app when it
/// ends, only if its user agreed to send reports. Times in milliseconds, rates per second.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionReport {
    /// The app's version.
    pub app: String,
    /// The rendezvous session, through the server (none for a direct link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<u64>,
    /// The host, a computer of the account (none for a direct link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_computer_id: Option<i64>,
    pub host_name: String,
    /// Unix seconds, when the host accepted the session.
    pub started_at: i64,
    pub seconds: f64,
    /// Through the server's relay.
    pub relayed: bool,
    /// As the guest asked (the user may change the bitrate during the session).
    pub bitrate_kbps: u32,
    pub max_fps: u32,
    /// Why the session ended, if not normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Round trip on the control channel (once a second, queueing included).
    pub rtt_ms: Summary,
    /// Video packets that never arrived or arrived too late, after error correction.
    pub packets_lost: u64,
    pub streams: Vec<StreamQuality>,
    /// The session over time: one point per [`SessionReport::step`] seconds.
    pub timeline: Vec<QualityPoint>,
    pub step: u32,
}

/// The distribution of a per-second measure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub mean: f32,
    pub p50: f32,
    pub p95: f32,
    pub max: f32,
}

/// One video stream (a host display) of a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamQuality {
    pub display_id: u32,
    pub codec: crate::media::VideoCodec,
    pub width: u32,
    pub height: u32,
    /// The stream's frame rate (the host only sends frames when the screen changes).
    pub fps: u32,
    pub seconds: f64,
    pub mbps: Summary,
    /// Frames shown per second.
    pub shown_fps: Summary,
    /// On the host, per frame (seconds without frames left out, like the next three).
    pub encode_ms: Summary,
    /// On the guest, per frame.
    pub decode_ms: Summary,
    /// Estimated: encode + half the round trip + decode (no capture, no display).
    pub latency_ms: Summary,
    pub frames: u64,
    /// Frames missing (the picture waits for a keyframe).
    pub frames_lost: u64,
    pub keyframe_requests: u64,
}

/// A step of a session: averages, losses summed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct QualityPoint {
    /// Seconds since the start.
    pub t: u32,
    /// Every stream.
    pub mbps: f32,
    /// Frames shown per second, of the stream showing the most.
    pub fps: f32,
    pub rtt_ms: f32,
    /// The worst stream's.
    pub latency_ms: f32,
    pub frames_lost: u32,
    pub packets_lost: u32,
}

/// `GET /api/v1/info` (no authentication): how apps reach the rendezvous.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// Host name or IP of the rendezvous and relay (UDP).
    pub rendezvous_host: String,
    pub rendezvous_port: u16,
    /// Lowercase hex SHA-256 of the rendezvous certificate (DER), pinned by apps.
    pub fingerprint: String,
    /// Relaying is available (when no direct path between two computers works).
    pub relay: bool,
    /// Always false: only accounts connect through a server. Older versions routed guests
    /// with one-time codes when true (and their hosts sent their codes); kept so that they
    /// read false.
    #[serde(default)]
    pub codes: bool,
    /// Hosts may say how many guests they have (`AppMsg::Guests`). False from older servers,
    /// which would drop the connection.
    #[serde(default)]
    pub presence: bool,
}
