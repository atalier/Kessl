//! GPU color conversion and scaling with the D3D11 video processor (fixed-function hardware).

use crate::d3d::D3D;
use anyhow::Result;
use std::mem::ManuallyDrop;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::Interface;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conversion {
    /// Desktop BGRA (full range sRGB) → NV12 BT.709 limited range (host, before encoding).
    RgbToYuv,
    /// NV12 BT.709 limited range → BGRA full range (client, before presenting).
    YuvToRgb,
}

pub struct VideoProcessor {
    vdev: ID3D11VideoDevice,
    vctx: ID3D11VideoContext,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    input_cache: Option<(usize, u32, ID3D11VideoProcessorInputView)>,
    output_cache: Vec<(usize, ID3D11VideoProcessorOutputView)>,
    pub in_size: (u32, u32),
    pub out_size: (u32, u32),
}

unsafe impl Send for VideoProcessor {}

impl VideoProcessor {
    pub fn new(d3d: &D3D, in_size: (u32, u32), out_size: (u32, u32), fps: u32, conv: Conversion) -> Result<Self> {
        unsafe {
            let rate = DXGI_RATIONAL { Numerator: fps.max(1), Denominator: 1 };
            let desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                InputFrameRate: rate,
                InputWidth: in_size.0,
                InputHeight: in_size.1,
                OutputFrameRate: rate,
                OutputWidth: out_size.0,
                OutputHeight: out_size.1,
                Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
            };
            let vdev = d3d.video_device.clone();
            let vctx = d3d.video_context.clone();
            let enumerator = vdev.CreateVideoProcessorEnumerator(&desc)?;
            let processor = vdev.CreateVideoProcessor(&enumerator, 0)?;

            let (in_cs, out_cs) = match conv {
                Conversion::RgbToYuv => (
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                ),
                Conversion::YuvToRgb => (
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                ),
            };
            if let Ok(vctx1) = vctx.cast::<ID3D11VideoContext1>() {
                vctx1.VideoProcessorSetStreamColorSpace1(&processor, 0, in_cs);
                vctx1.VideoProcessorSetOutputColorSpace1(&processor, out_cs);
            } else {
                // Legacy bitfield: bit0 Usage(0=playback), bit1 RGB_Range(0=full),
                // bit2 YCbCr_Matrix(1=BT.709), bit4-5 Nominal_Range(1=16-235)
                // bitfield: Usage, RGB_Range, YCbCr_Matrix, YCbCr_xvYCC, Nominal_Range
                #[allow(clippy::unusual_byte_groupings)]
                let yuv = D3D11_VIDEO_PROCESSOR_COLOR_SPACE { _bitfield: 0b01_0_1_0_0 };
                #[allow(clippy::unusual_byte_groupings)]
                let rgb = D3D11_VIDEO_PROCESSOR_COLOR_SPACE { _bitfield: 0b00_0_1_0_0 };
                let (i, o) = if conv == Conversion::RgbToYuv { (rgb, yuv) } else { (yuv, rgb) };
                vctx.VideoProcessorSetStreamColorSpace(&processor, 0, &i);
                vctx.VideoProcessorSetOutputColorSpace(&processor, &o);
            }
            vctx.VideoProcessorSetStreamFrameFormat(&processor, 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
            // No driver "enhancements": they cost time and alter colors.
            vctx.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            let black = D3D11_VIDEO_COLOR {
                Anonymous: D3D11_VIDEO_COLOR_0 {
                    RGBA: D3D11_VIDEO_COLOR_RGBA { R: 0.0, G: 0.0, B: 0.0, A: 1.0 },
                },
            };
            vctx.VideoProcessorSetOutputBackgroundColor(&processor, false, &black);

            Ok(Self {
                vdev,
                vctx,
                enumerator,
                processor,
                input_cache: None,
                output_cache: Vec::new(),
                in_size,
                out_size,
            })
        }
    }

    fn input_view(&mut self, tex: &ID3D11Texture2D, slice: u32) -> Result<ID3D11VideoProcessorInputView> {
        let key = tex.as_raw() as usize;
        if let Some((k, s, v)) = &self.input_cache
            && *k == key && *s == slice {
                return Ok(v.clone());
            }
        let desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPIV { MipSlice: 0, ArraySlice: slice },
            },
        };
        let mut view = None;
        unsafe { self.vdev.CreateVideoProcessorInputView(tex, &self.enumerator, &desc, Some(&mut view))? };
        let view = view.unwrap();
        self.input_cache = Some((key, slice, view.clone()));
        Ok(view)
    }

    fn output_view(&mut self, tex: &ID3D11Texture2D) -> Result<ID3D11VideoProcessorOutputView> {
        let key = tex.as_raw() as usize;
        if let Some((_, v)) = self.output_cache.iter().find(|(k, _)| *k == key) {
            return Ok(v.clone());
        }
        let desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
            },
        };
        let mut view = None;
        unsafe { self.vdev.CreateVideoProcessorOutputView(tex, &self.enumerator, &desc, Some(&mut view))? };
        let view = view.unwrap();
        if self.output_cache.len() >= 16 {
            self.output_cache.remove(0);
        }
        self.output_cache.push((key, view.clone()));
        Ok(view)
    }

    /// Forgets cached output views (call before resizing a swapchain).
    pub fn clear_output_views(&mut self) {
        self.output_cache.clear();
    }

    /// Converts/scales `input` (array slice `slice`) into `output`.
    /// `dest`: destination rectangle inside `output` (letterboxing), whole output if `None`.
    pub fn blt(&mut self, input: &ID3D11Texture2D, slice: u32, output: &ID3D11Texture2D, dest: Option<RECT>) -> Result<()> {
        let in_view = self.input_view(input, slice)?;
        let out_view = self.output_view(output)?;
        unsafe {
            let src = RECT { left: 0, top: 0, right: self.in_size.0 as i32, bottom: self.in_size.1 as i32 };
            let full = RECT { left: 0, top: 0, right: self.out_size.0 as i32, bottom: self.out_size.1 as i32 };
            let dst = dest.unwrap_or(full);
            self.vctx.VideoProcessorSetStreamSourceRect(&self.processor, 0, true, Some(&src));
            self.vctx.VideoProcessorSetStreamDestRect(&self.processor, 0, true, Some(&dst));
            self.vctx.VideoProcessorSetOutputTargetRect(&self.processor, true, Some(&full));

            let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                OutputIndex: 0,
                InputFrameOrField: 0,
                PastFrames: 0,
                FutureFrames: 0,
                ppPastSurfaces: std::ptr::null_mut(),
                pInputSurface: ManuallyDrop::new(Some(in_view)),
                ppFutureSurfaces: std::ptr::null_mut(),
                ppPastSurfacesRight: std::ptr::null_mut(),
                pInputSurfaceRight: ManuallyDrop::new(None),
                ppFutureSurfacesRight: std::ptr::null_mut(),
            };
            let res = self.vctx.VideoProcessorBlt(&self.processor, &out_view, 0, std::slice::from_ref(&stream));
            ManuallyDrop::drop(&mut stream.pInputSurface);
            res?;
        }
        Ok(())
    }
}
