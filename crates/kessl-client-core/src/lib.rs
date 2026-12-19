//! kessl client core, shared by every client (Windows, Android...): the network session
//! ([`session`]), stream counters ([`stats`]) and the session's quality report ([`quality`]).
//! Decoding, rendering and input capture belong to each platform.

pub mod audio;
pub mod quality;
pub mod session;
pub mod stats;

use kessl_proto::link::ShareLink;
use kessl_proto::media::VideoCodec;

/// Host displays to show, one window each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DisplaySelection {
    /// The host's main display.
    #[default]
    Primary,
    /// Every host display.
    All,
    /// These host display ids.
    These(Vec<u32>),
}

impl DisplaySelection {
    /// Displays to request in Hello (empty: the host's primary).
    pub fn ids(&self) -> Vec<u32> {
        match self {
            Self::These(ids) => ids.clone(),
            _ => Vec::new(),
        }
    }
}

/// Where to connect.
#[derive(Clone)]
pub enum Target {
    /// A share link: straight to the host.
    Link(ShareLink),
    /// A computer of the account this app is signed in to, through its kessl server (NAT
    /// traversal, relay).
    Computer { server: kessl_proto::server::ServerInfo, token: String, computer_id: i64 },
    /// A one-time code a host gave, through a kessl server (no account needed).
    Code { server: kessl_proto::server::ServerInfo, code: String },
}

impl std::fmt::Debug for Target {
    // no secrets in logs
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Link(l) => write!(f, "Link({}:{})", l.host, l.port),
            Self::Computer { server, computer_id, .. } => write!(f, "Computer({computer_id} via {})", server.rendezvous_host),
            Self::Code { server, .. } => write!(f, "Code(via {})", server.rendezvous_host),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub target: Target,
    pub client_name: String,
    /// Codecs in order of preference. The platform offers only those it can decode: the
    /// session sends them as they are.
    pub codecs: Vec<VideoCodec>,
    /// The most the host sends (Mbit/s × 1000).
    pub bitrate_kbps: u32,
    /// Below `bitrate_kbps`, follow what the network carries (adaptive bitrate).
    pub adaptive: bool,
    pub max_fps: u32,
    pub audio: bool,
    pub input: bool,
    pub displays: DisplaySelection,
    pub fullscreen: bool,
    /// The platform sends and receives files (the host offers it to guests in control).
    pub files: bool,
    /// Files to send to the host once the session opens (needs `files`).
    pub send_files: Vec<std::path::PathBuf>,
    /// Record every window from the start (`Videos\kessl`).
    pub record: bool,
    /// The user agreed to send reports: through a server, tell it how the connection went
    /// (direct, relayed or failed, and how long it took); at the end, sum up the session's
    /// quality.
    pub reports: bool,
}
