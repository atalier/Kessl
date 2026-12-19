//! D3D11 device creation.

use anyhow::{Context, Result};
use windows::Win32::Foundation::{HMODULE, LUID};
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::core::Interface;

/// A D3D11 device with video support, shared by capture, conversion and codecs.
#[derive(Clone)]
pub struct D3D {
    pub device: ID3D11Device,
    pub context: ID3D11DeviceContext,
    pub video_device: ID3D11VideoDevice,
    pub video_context: ID3D11VideoContext,
    pub adapter: IDXGIAdapter1,
    pub adapter_name: String,
    pub luid: LUID,
}

// The device is free-threaded and the immediate context is protected by
// ID3D11Multithread::SetMultithreadProtected(true).
unsafe impl Send for D3D {}
unsafe impl Sync for D3D {}

impl D3D {
    /// Creates a device on `adapter`, or on the default adapter.
    pub fn new(adapter: Option<&IDXGIAdapter1>) -> Result<Self> {
        unsafe {
            let adapter = match adapter {
                Some(a) => a.clone(),
                None => {
                    let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
                    factory.EnumAdapters1(0)?
                }
            };
            let mut device = None;
            let mut context = None;
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1]),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .with_context(|| {
                let name = adapter
                    .GetDesc1()
                    .map(|d| String::from_utf16_lossy(&d.Description).trim_end_matches('\0').to_string())
                    .unwrap_or_default();
                format!(
                    "'{name}' has no hardware video support: {}",
                    crate::display::adapter_hint(&name)
                        .unwrap_or("update or install the GPU driver")
                )
            })?;
            let device = device.unwrap();
            let context = context.unwrap();

            let mt: ID3D11Multithread = context.cast()?;
            let _ = mt.SetMultithreadProtected(true);
            // Latency-critical GPU work (capture conversion, encode, present) must not queue
            // behind other applications' rendering. Best effort: may need privileges.
            if let Ok(dxgi) = device.cast::<IDXGIDevice>()
                && let Err(e) = dxgi.SetGPUThreadPriority(7) {
                    tracing::debug!("SetGPUThreadPriority: {e}");
                }

            let video_device: ID3D11VideoDevice = device.cast()?;
            let video_context: ID3D11VideoContext = context.cast()?;
            let desc = adapter.GetDesc1()?;
            let adapter_name = String::from_utf16_lossy(&desc.Description)
                .trim_end_matches('\0')
                .to_string();
            Ok(Self {
                device,
                context,
                video_device,
                video_context,
                adapter,
                adapter_name,
                luid: desc.AdapterLuid,
            })
        }
    }

    pub fn create_texture(
        &self,
        width: u32,
        height: u32,
        format: DXGI_FORMAT,
        bind: D3D11_BIND_FLAG,
    ) -> Result<ID3D11Texture2D> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: format,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: bind.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex = None;
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut tex))? };
        Ok(tex.unwrap())
    }
}

/// A plain device (no video engine needed), e.g. to capture a display whose adapter cannot
/// encode.
pub fn create_device(adapter: &IDXGIAdapter1) -> Result<(ID3D11Device, ID3D11DeviceContext)> {
    let mut device = None;
    let mut context = None;
    unsafe {
        D3D11CreateDevice(
            adapter,
            D3D_DRIVER_TYPE_UNKNOWN,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )
        .context("D3D11CreateDevice failed")?;
    }
    Ok((device.unwrap(), context.unwrap()))
}

/// Hardware GPUs with a video engine, most dedicated memory first (discrete before
/// integrated), for encoding when the captured display's own adapter cannot.
pub fn video_adapters() -> Vec<D3D> {
    let mut found: Vec<(usize, D3D)> = Vec::new();
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else { return Vec::new() };
        let mut i = 0;
        while let Ok(adapter) = factory.EnumAdapters1(i) {
            i += 1;
            let Ok(desc) = adapter.GetDesc1() else { continue };
            if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 {
                continue;
            }
            if let Ok(d3d) = D3D::new(Some(&adapter)) {
                found.push((desc.DedicatedVideoMemory, d3d));
            }
        }
    }
    found.sort_by_key(|(mem, _)| std::cmp::Reverse(*mem));
    found.into_iter().map(|(_, d)| d).collect()
}

pub fn texture_size(tex: &ID3D11Texture2D) -> (u32, u32) {
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    unsafe { tex.GetDesc(&mut desc) };
    (desc.Width, desc.Height)
}
