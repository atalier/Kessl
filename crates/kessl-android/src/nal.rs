//! Annex B access units: MediaCodec is configured with the stream's parameter sets
//! (`csd-0`, `csd-1`), which the host sends in front of each keyframe.

use kessl_proto::media::VideoCodec;

/// One NAL unit, with its start code.
struct Unit<'a> {
    bytes: &'a [u8],
    /// First byte after the start code (the NAL header).
    header: u8,
}

fn units(data: &[u8]) -> Vec<Unit<'_>> {
    // (start code position, payload position)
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
    starts
        .iter()
        .enumerate()
        .filter_map(|(k, &(sc, payload))| {
            let end = starts.get(k + 1).map_or(data.len(), |next| next.0);
            (payload < end).then(|| Unit { bytes: &data[sc..end], header: data[payload] })
        })
        .collect()
}

/// A keyframe's parameter sets, as MediaCodec wants them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// H.264: the SPS. HEVC: VPS, SPS and PPS.
    pub csd0: Vec<u8>,
    /// H.264: the PPS. HEVC: empty.
    pub csd1: Vec<u8>,
}

/// The parameter sets at the front of a keyframe (`None` if it has none).
pub fn config(codec: VideoCodec, au: &[u8]) -> Option<Config> {
    let mut cfg = Config::default();
    for u in units(au) {
        match codec {
            VideoCodec::H264 => match u.header & 0x1f {
                7 => cfg.csd0.extend_from_slice(u.bytes),
                8 => cfg.csd1.extend_from_slice(u.bytes),
                _ => {}
            },
            VideoCodec::Hevc => {
                if matches!((u.header >> 1) & 0x3f, 32..=34) {
                    cfg.csd0.extend_from_slice(u.bytes);
                }
            }
        }
    }
    let complete = match codec {
        VideoCodec::H264 => !cfg.csd0.is_empty() && !cfg.csd1.is_empty(),
        VideoCodec::Hevc => !cfg.csd0.is_empty(),
    };
    complete.then_some(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_parameter_sets() {
        let sps = [0, 0, 0, 1, 0x67, 1, 2, 3];
        let pps = [0, 0, 0, 1, 0x68, 4];
        let idr = [0, 0, 1, 0x65, 9, 9, 9];
        let au = [&sps[..], &pps, &idr].concat();
        assert_eq!(config(VideoCodec::H264, &au), Some(Config { csd0: sps.to_vec(), csd1: pps.to_vec() }));
        assert_eq!(config(VideoCodec::H264, &idr), None);
    }

    #[test]
    fn hevc_parameter_sets() {
        let vps = [0, 0, 0, 1, 0x40, 1, 7];
        let sps = [0, 0, 0, 1, 0x42, 1, 8];
        let pps = [0, 0, 0, 1, 0x44, 1, 9];
        let idr = [0, 0, 0, 1, 0x26, 1, 5];
        let au = [&vps[..], &sps, &pps, &idr].concat();
        let cfg = config(VideoCodec::Hevc, &au).unwrap();
        assert_eq!(cfg.csd0, [&vps[..], &sps, &pps].concat());
        assert!(cfg.csd1.is_empty());
    }
}
