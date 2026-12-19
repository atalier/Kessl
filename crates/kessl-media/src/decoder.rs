//! Hardware video decoder: Media Foundation decoder MFT with DXVA (D3D11), low-latency mode.
//! Decoded frames stay on the GPU as NV12 texture array slices.

use crate::d3d::D3D;
use crate::mf;
use anyhow::{Context, Result, bail};
use kessl_proto::media::VideoCodec;
use std::mem::ManuallyDrop;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::*;
use windows::core::Interface;

pub struct DecodedFrame {
    pub texture: ID3D11Texture2D,
    pub subresource: u32,
    pub pts_us: u64,
    /// Keeps the decoder surface alive until the frame is presented.
    _sample: IMFSample,
}

pub struct Decoder {
    transform: IMFTransform,
    _manager: IMFDXGIDeviceManager,
    pub codec: VideoCodec,
}

impl Decoder {
    pub fn new(d3d: &D3D, codec: VideoCodec, width: u32, height: u32, fps: u32) -> Result<Self> {
        mf::startup()?;
        unsafe {
            let clsid = match codec {
                VideoCodec::H264 => CLSID_MSH264DecoderMFT,
                VideoCodec::Hevc => CLSID_MSH265DecoderMFT,
            };
            let transform: IMFTransform = CoCreateInstance(&clsid, None, CLSCTX_INPROC_SERVER)
                .with_context(|| format!("{codec:?} decoder not available"))?;
            let attrs = transform.GetAttributes()?;
            if attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) == 0 {
                bail!("{codec:?} decoder is not D3D11 aware");
            }
            attrs.SetUINT32(&MF_LOW_LATENCY, 1)?;
            let manager = mf::device_manager(d3d)?;
            transform
                .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)
                .context("no hardware (DXVA) decoding for this stream")?;
            if let Ok(out_attrs) = transform.GetOutputStreamAttributes(0) {
                let _ = out_attrs.SetUINT32(
                    &MF_SA_D3D11_BINDFLAGS,
                    (D3D11_BIND_DECODER.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                );
            }
            let subtype = match codec {
                VideoCodec::H264 => MFVideoFormat_H264,
                VideoCodec::Hevc => MFVideoFormat_HEVC,
            };
            let in_type = mf::video_type(&subtype, width, height, fps)?;
            transform.SetInputType(0, &in_type, 0).context("decoder SetInputType")?;
            let dec = Self { transform, _manager: manager, codec };
            dec.select_output_type()?;
            dec.transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
            dec.transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            tracing::info!("decoder: {codec:?} DXVA on {}", d3d.adapter_name);
            Ok(dec)
        }
    }

    fn select_output_type(&self) -> Result<()> {
        unsafe {
            for i in 0.. {
                let Ok(t) = self.transform.GetOutputAvailableType(0, i) else { break };
                if t.GetGUID(&MF_MT_SUBTYPE)? == MFVideoFormat_NV12 {
                    self.transform.SetOutputType(0, &t, 0)?;
                    return Ok(());
                }
            }
        }
        bail!("decoder does not output NV12")
    }

    /// Decodes one access unit; returns the most recent decoded frame, if any.
    pub fn decode(&mut self, data: &[u8], pts_us: u64, keyframe: bool) -> Result<Option<DecodedFrame>> {
        let sample = mf::sample_from_bytes(data, (pts_us * 10) as i64)?;
        unsafe {
            if keyframe {
                sample.SetUINT32(&MFSampleExtension_CleanPoint, 1)?;
            }
        }
        let mut latest = None;
        loop {
            match unsafe { self.transform.ProcessInput(0, &sample, 0) } {
                Ok(()) => break,
                Err(e) if e.code() == MF_E_NOTACCEPTING => {
                    // output pending: drain it first
                    match self.pull()? {
                        Some(f) => latest = Some(f),
                        None => bail!("decoder neither accepts input nor produces output"),
                    }
                }
                Err(e) => return Err(e).context("decoder rejected the access unit"),
            }
        }
        while let Some(f) = self.pull()? {
            latest = Some(f);
        }
        Ok(latest)
    }

    fn pull(&mut self) -> Result<Option<DecodedFrame>> {
        loop {
            unsafe {
                let mut buffers = [MFT_OUTPUT_DATA_BUFFER {
                    dwStreamID: 0,
                    pSample: ManuallyDrop::new(None),
                    dwStatus: 0,
                    pEvents: ManuallyDrop::new(None),
                }];
                let mut status = 0u32;
                let result = self.transform.ProcessOutput(0, &mut buffers, &mut status);
                let sample = ManuallyDrop::take(&mut buffers[0].pSample);
                drop(ManuallyDrop::take(&mut buffers[0].pEvents));
                match result {
                    Ok(()) => {
                        let Some(sample) = sample else { return Ok(None) };
                        let buffer = sample.GetBufferByIndex(0)?;
                        let dxgi: IMFDXGIBuffer = buffer.cast()?;
                        let mut raw = std::ptr::null_mut();
                        dxgi.GetResource(&ID3D11Texture2D::IID, &mut raw)?;
                        let texture = ID3D11Texture2D::from_raw(raw);
                        let subresource = dxgi.GetSubresourceIndex()?;
                        let pts_us = (sample.GetSampleTime().unwrap_or(0) / 10) as u64;
                        return Ok(Some(DecodedFrame { texture, subresource, pts_us, _sample: sample }));
                    }
                    Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => return Ok(None),
                    Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                        self.select_output_type()?;
                        continue;
                    }
                    Err(e) => return Err(e).context("decoder ProcessOutput"),
                }
            }
        }
    }
}

/// Whether this machine can decode `codec` with a D3D11-aware Media Foundation decoder.
pub fn is_supported(codec: VideoCodec) -> bool {
    if mf::startup().is_err() {
        return false;
    }
    let clsid = match codec {
        VideoCodec::H264 => CLSID_MSH264DecoderMFT,
        VideoCodec::Hevc => CLSID_MSH265DecoderMFT,
    };
    unsafe {
        let Ok(t) = CoCreateInstance::<_, IMFTransform>(&clsid, None, CLSCTX_INPROC_SERVER) else {
            return false;
        };
        t.GetAttributes()
            .and_then(|a| a.GetUINT32(&MF_SA_D3D11_AWARE))
            .map(|v| v != 0)
            .unwrap_or(false)
    }
}
