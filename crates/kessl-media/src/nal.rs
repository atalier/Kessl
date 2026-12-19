//! Annex B bitstream helpers: split parameter sets (sent reliably by kyproto as "config"
//! packets) from frame data, and detect keyframes.

use kessl_proto::media::VideoCodec;

/// Iterates over NAL units (payload without start code) of an Annex B buffer, yielding
/// `(start_code_offset, nal_offset, nal_end)`.
pub fn nal_units(data: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let sc = if i > 0 && data[i - 1] == 0 { i - 1 } else { i };
            starts.push((sc, i + 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(starts.len());
    for (k, &(sc, nal)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map(|&(next_sc, _)| next_sc).unwrap_or(data.len());
        out.push((sc, nal, end));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NalKind {
    ParameterSet,
    Keyframe,
    Frame,
    Other,
}

pub fn classify(codec: VideoCodec, header: u8) -> NalKind {
    match codec {
        VideoCodec::H264 => match header & 0x1f {
            7 | 8 => NalKind::ParameterSet,
            5 => NalKind::Keyframe,
            1..=4 => NalKind::Frame,
            _ => NalKind::Other, // SEI(6), AUD(9), ...
        },
        VideoCodec::Hevc => match (header >> 1) & 0x3f {
            32..=34 => NalKind::ParameterSet,
            16..=21 => NalKind::Keyframe, // BLA/IDR/CRA
            0..=9 => NalKind::Frame,
            _ => NalKind::Other,
        },
    }
}

/// An encoded access unit split for transport.
#[derive(Debug, Default)]
pub struct SplitFrame {
    /// Parameter sets (VPS/SPS/PPS) with start codes, if present in the access unit.
    pub config: Option<Vec<u8>>,
    /// Remaining NAL units with start codes (access unit delimiters dropped).
    pub frame: Vec<u8>,
    pub keyframe: bool,
}

pub fn split(codec: VideoCodec, data: &[u8]) -> SplitFrame {
    let mut config = Vec::new();
    let mut frame = Vec::with_capacity(data.len());
    let mut keyframe = false;
    for (sc, nal, end) in nal_units(data) {
        if nal >= end {
            continue;
        }
        let unit = &data[sc..end];
        match classify(codec, data[nal]) {
            NalKind::ParameterSet => config.extend_from_slice(unit),
            NalKind::Keyframe => {
                keyframe = true;
                frame.extend_from_slice(unit);
            }
            NalKind::Frame => frame.extend_from_slice(unit),
            NalKind::Other => {
                let is_aud = match codec {
                    VideoCodec::H264 => data[nal] & 0x1f == 9,
                    VideoCodec::Hevc => (data[nal] >> 1) & 0x3f == 35,
                };
                if !is_aud {
                    frame.extend_from_slice(unit);
                }
            }
        }
    }
    SplitFrame { config: (!config.is_empty()).then_some(config), frame, keyframe }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_h264_idr() {
        let au = [
            0, 0, 0, 1, 0x09, 0xf0, // AUD
            0, 0, 0, 1, 0x67, 1, 2, // SPS
            0, 0, 0, 1, 0x68, 3, // PPS
            0, 0, 1, 0x65, 4, 5, 6, // IDR
        ];
        let s = split(VideoCodec::H264, &au);
        assert!(s.keyframe);
        assert_eq!(s.config.unwrap(), vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3]);
        assert_eq!(s.frame, vec![0, 0, 1, 0x65, 4, 5, 6]);
    }

    #[test]
    fn split_h264_p() {
        let au = [0, 0, 0, 1, 0x41, 9, 9];
        let s = split(VideoCodec::H264, &au);
        assert!(!s.keyframe);
        assert!(s.config.is_none());
        assert_eq!(s.frame, au.to_vec());
    }
}
