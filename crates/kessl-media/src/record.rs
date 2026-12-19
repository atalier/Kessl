//! Records a stream to an MP4 file as it arrives (no re-encoding: the host's H.264 / HEVC goes
//! into the file as is), with Media Foundation's sink writer. The file starts at a keyframe;
//! its timeline follows the host's timestamps.

use crate::mf;
use anyhow::{Context, Result, bail};
use kessl_proto::media::VideoCodec;
use std::path::{Path, PathBuf};
use windows::Win32::Media::MediaFoundation::*;
use windows::core::HSTRING;

pub struct Recorder {
    writer: IMFSinkWriter,
    stream: u32,
    path: PathBuf,
    /// Host timestamp of the first frame (µs).
    start_us: Option<u64>,
    last_us: u64,
    frame_100ns: i64,
    frames: u64,
}

// The sink writer is free-threaded; one thread uses a recorder at a time.
unsafe impl Send for Recorder {}

impl Recorder {
    /// A new MP4 file at `path` for a `width`x`height` stream at up to `fps`.
    pub fn create(path: &Path, codec: VideoCodec, width: u32, height: u32, fps: u32) -> Result<Self> {
        mf::startup()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let subtype = match codec {
            VideoCodec::H264 => MFVideoFormat_H264,
            VideoCodec::Hevc => MFVideoFormat_HEVC,
        };
        unsafe {
            let mut attrs = None;
            MFCreateAttributes(&mut attrs, 2)?;
            let attrs = attrs.context("no attributes")?;
            // MP4 even if the name says otherwise; written as frames come (no reordering)
            attrs.SetGUID(&MF_TRANSCODE_CONTAINERTYPE, &MFTranscodeContainerType_MPEG4)?;
            attrs.SetUINT32(&MF_SINK_WRITER_DISABLE_THROTTLING, 1)?;
            let writer = MFCreateSinkWriterFromURL(&HSTRING::from(path.as_os_str()), None, &attrs)
                .with_context(|| format!("cannot create {}", path.display()))?;
            let media_type = mf::video_type(&subtype, width, height, fps)?;
            let stream = writer.AddStream(&media_type).context("AddStream")?;
            // the same type in: passthrough, nothing is encoded
            writer.SetInputMediaType(stream, &media_type, None).context("SetInputMediaType")?;
            writer.BeginWriting().context("BeginWriting")?;
            Ok(Self {
                writer,
                stream,
                path: path.to_path_buf(),
                start_us: None,
                last_us: 0,
                frame_100ns: 10_000_000 / fps.max(1) as i64,
                frames: 0,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the file has its first (key)frame.
    pub fn started(&self) -> bool {
        self.start_us.is_some()
    }

    /// Adds an access unit (Annex B, with its parameter sets on keyframes). Frames before the
    /// first keyframe are skipped (false).
    pub fn write(&mut self, au: &[u8], pts_us: u64, keyframe: bool) -> Result<bool> {
        let start = match self.start_us {
            Some(s) => s,
            None if keyframe => *self.start_us.insert(pts_us),
            None => return Ok(false),
        };
        // timestamps must grow (by a millisecond at least, or players see duplicates): a frame
        // with an older one (a restarted encoder) follows the last
        let pts = pts_us.saturating_sub(start).max(if self.frames > 0 { self.last_us + 1000 } else { 0 });
        self.last_us = pts;
        unsafe {
            let buffer = MFCreateMemoryBuffer(au.len() as u32)?;
            let mut ptr = std::ptr::null_mut();
            buffer.Lock(&mut ptr, None, None)?;
            std::ptr::copy_nonoverlapping(au.as_ptr(), ptr, au.len());
            buffer.Unlock()?;
            buffer.SetCurrentLength(au.len() as u32)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(pts as i64 * 10)?;
            sample.SetSampleDuration(self.frame_100ns)?;
            if keyframe {
                sample.SetUINT32(&MFSampleExtension_CleanPoint, 1)?;
            }
            self.writer.WriteSample(self.stream, &sample).context("WriteSample")?;
        }
        self.frames += 1;
        Ok(true)
    }

    /// Completes the file (without it, the file is unreadable). Returns its path, or an
    /// error if nothing was recorded (the empty file is removed).
    pub fn finish(self) -> Result<PathBuf> {
        let finalized = unsafe { self.writer.Finalize() };
        if self.frames == 0 {
            drop(self.writer);
            let _ = std::fs::remove_file(&self.path);
            bail!("nothing was recorded (no keyframe came)");
        }
        finalized.context("cannot complete the recording")?;
        Ok(self.path)
    }
}

/// Where recordings go: `Videos\kessl\<host> <date time>.mp4`.
pub fn default_path(host: &str) -> PathBuf {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let host: String = host.chars().filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' ')).collect();
    let now = local_time_stamp();
    home.join("Videos").join("Kessl").join(format!("{} {now}.mp4", host.trim()))
}

fn local_time_stamp() -> String {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!("{:04}-{:02}-{:02} {:02}.{:02}.{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}
