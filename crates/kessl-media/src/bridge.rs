//! Cross-adapter frame transfer through system memory: capture on an adapter without a video
//! engine (e.g. a VM's emulated display, Windows' Basic Render Driver) and encode on a real GPU.
//! Costs one GPU→CPU→GPU copy per frame (a few ms at 1080p).

use crate::d3d::{D3D, texture_size};
use anyhow::Result;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;

pub struct Bridge {
    pub device: ID3D11Device,
    context: ID3D11DeviceContext,
    staging: Option<ID3D11Texture2D>,
    target: Option<ID3D11Texture2D>,
    size: (u32, u32),
}

// Used by a single thread at a time.
unsafe impl Send for Bridge {}

impl Bridge {
    /// `device`/`context`: the capture device (source side).
    pub fn new(device: ID3D11Device, context: ID3D11DeviceContext) -> Self {
        Self { device, context, staging: None, target: None, size: (0, 0) }
    }

    /// Copies `src` (on the source device) into a texture on `dst` and returns it (the same
    /// texture every call while the size is unchanged).
    pub fn transfer(&mut self, src: &ID3D11Texture2D, dst: &D3D) -> Result<ID3D11Texture2D> {
        unsafe {
            let size = texture_size(src);
            if self.size != size || self.staging.is_none() {
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                src.GetDesc(&mut desc);
                let staging_desc = D3D11_TEXTURE2D_DESC {
                    MipLevels: 1,
                    ArraySize: 1,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                    ..desc
                };
                let mut staging = None;
                self.device.CreateTexture2D(&staging_desc, None, Some(&mut staging))?;
                let target_desc = D3D11_TEXTURE2D_DESC {
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32,
                    CPUAccessFlags: 0,
                    ..staging_desc
                };
                let mut target = None;
                dst.device.CreateTexture2D(&target_desc, None, Some(&mut target))?;
                self.staging = staging;
                self.target = target;
                self.size = size;
            }
            let staging = self.staging.as_ref().unwrap();
            let target = self.target.as_ref().unwrap();
            self.context.CopyResource(staging, src);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context.Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            dst.context.UpdateSubresource(target, 0, None, mapped.pData, mapped.RowPitch, 0);
            self.context.Unmap(staging, 0);
            Ok(target.clone())
        }
    }
}
