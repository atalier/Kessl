//! Control messages, exchanged on the reliable kyproto data endpoint
//! [`CONTROL_ENDPOINT_ID`](crate::CONTROL_ENDPOINT_ID), encoded with MessagePack.

use crate::media::{AudioCodec, VideoCodec};
use anyhow::Result;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Guest -> host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    Hello(Hello),
    Ping { seq: u32, client_time_us: u64 },
    /// The decoder lost sync on this stream: the host must send a keyframe.
    RequestKeyframe { stream_id: u8 },
    /// The video bitrate the guest chose: the most the host sends (with adaptive bitrate, it
    /// sends less when the link carries less).
    SetBitrate { kbps: u32 },
    /// Watch these host displays from now on (one stream each, in this order); streams of
    /// displays not listed end.
    SetDisplays { displays: Vec<u32> },
    Bye,
}

/// Host -> guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostMsg {
    Welcome(Welcome),
    Pong { seq: u32, client_time_us: u64 },
    /// A video stream is available on kyproto endpoint `endpoint_id`.
    VideoStream(VideoStreamInfo),
    /// A video stream stopped (its display is no longer watched).
    StreamEnded { stream_id: u8 },
    /// A requested display cannot be streamed.
    DisplayError { display_id: u32, reason: String },
    /// An audio stream is available on kyproto endpoint `endpoint_id`.
    AudioStream(AudioStreamInfo),
    /// The kyproto input endpoint (kynput packets, both directions).
    InputStream { endpoint_id: u16 },
    /// The kyproto clock sync endpoint (host is the clock server).
    ClockSync { endpoint_id: u16 },
    /// File transfer, both ways, on kyproto data endpoint `endpoint_id` (`kessl_net::files`):
    /// to guests that control the host.
    FileStream { endpoint_id: u16 },
    /// Shared control: who has the keyboard and mouse now, among the `guests` that may
    /// control (`you`: this guest). Others take it by clicking or typing once the guest in
    /// control has been idle for 2 s; until then their keyboard and mouse are ignored.
    Control { holder: Option<String>, you: bool, guests: u32 },
    Bye { reason: String },
    /// The host's displays changed (connected, disconnected, moved, new mode): the new list.
    /// Ids stay the same for a monitor; streams of displays that changed restart.
    Displays { displays: Vec<DisplayInfo> },
    /// Adaptive bitrate: the video now runs at `kbps` (the guest's choice is `max_kbps`).
    /// `reason`: why it went down (none: it went up).
    Bitrate { kbps: u32, max_kbps: u32, reason: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_version: u32,
    pub client_name: String,
    pub prefs: StreamPrefs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamPrefs {
    pub codecs: Vec<VideoCodec>,
    pub max_fps: u32,
    pub bitrate_kbps: u32,
    pub audio: bool,
    pub input: bool,
    /// Displays to stream (host display ids). Empty = host primary display.
    pub displays: Vec<u32>,
    /// Follow what the link carries, up to `bitrate_kbps` (else: always `bitrate_kbps`).
    pub adaptive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    pub protocol_version: u32,
    pub host_name: String,
    pub displays: Vec<DisplayInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub id: u32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoStreamInfo {
    pub stream_id: u8,
    pub endpoint_id: u16,
    pub display_id: u32,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioStreamInfo {
    pub endpoint_id: u16,
    pub codec: AudioCodec,
    pub sample_rate: u32,
    pub channels: u16,
}

pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>> {
    Ok(rmp_serde::to_vec(msg)?)
}

pub fn decode<T: DeserializeOwned>(buf: &[u8]) -> Result<T> {
    Ok(rmp_serde::from_slice(buf)?)
}
