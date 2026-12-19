//! Media identifiers and per-frame header.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    H264,
    Hevc,
}

impl VideoCodec {
    /// Codec id carried in the kyproto `CodecPacket` (same values as scrcpy/Kyber).
    pub const fn kyber_id(self) -> u32 {
        match self {
            VideoCodec::H264 => 0x6832_3634, // "h264"
            VideoCodec::Hevc => 0x6832_3635, // "h265"
        }
    }

    pub const fn from_kyber_id(id: u32) -> Option<Self> {
        match id {
            0x6832_3634 => Some(VideoCodec::H264),
            0x6832_3635 => Some(VideoCodec::Hevc),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioCodec {
    Opus,
}

impl AudioCodec {
    /// The codec id in Kyber codec packets.
    pub const fn kyber_id(self) -> u32 {
        match self {
            AudioCodec::Opus => 0x6f70_7573, // "opus"
        }
    }
}

/// Header prepended to every encoded video frame (media packets only, not config packets).
///
/// kyproto's FEC receiver silently skips frames it could not recover in time; the frame
/// number lets the client detect the gap and ask for a keyframe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub frame_number: u32,
    /// Host encode duration, in microseconds (stats).
    pub encode_us: u16,
    pub flags: u8,
}

impl FrameHeader {
    pub const SIZE: usize = 8;
    /// The frame was produced because a keyframe was requested.
    pub const FLAG_KEYFRAME_RESPONSE: u8 = 1;

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.frame_number.to_be_bytes());
        out.extend_from_slice(&self.encode_us.to_be_bytes());
        out.push(self.flags);
        out.push(0);
    }

    pub fn read(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < Self::SIZE {
            return None;
        }
        let frame_number = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        let encode_us = u16::from_be_bytes(buf[4..6].try_into().unwrap());
        let flags = buf[6];
        Some((Self { frame_number, encode_us, flags }, &buf[Self::SIZE..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_roundtrip() {
        let h = FrameHeader { frame_number: 0xdead_beef, encode_us: 1234, flags: 1 };
        let mut v = Vec::new();
        h.write(&mut v);
        v.extend_from_slice(b"payload");
        let (h2, rest) = FrameHeader::read(&v).unwrap();
        assert_eq!(h, h2);
        assert_eq!(rest, b"payload");
    }
}
