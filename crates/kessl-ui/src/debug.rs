//! Debug aids.

use anyhow::Result;
use windows::Win32::Graphics::Direct3D11::*;

/// Debug aid (`KESSL_DUMP_FRAME=path`): writes a BGRA texture as a BMP file.
pub fn dump_bmp(device: &ID3D11Device, context: &ID3D11DeviceContext, tex: &ID3D11Texture2D, path: &str) -> Result<()> {
    unsafe {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        tex.GetDesc(&mut desc);
        desc.Usage = D3D11_USAGE_STAGING;
        desc.BindFlags = 0;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.MiscFlags = 0;
        let mut staging = None;
        device.CreateTexture2D(&desc, None, Some(&mut staging))?;
        let staging = staging.unwrap();
        context.CopyResource(&staging, tex);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        let (w, h) = (desc.Width as usize, desc.Height as usize);
        let img = (w * h * 4) as u32;
        let mut file = Vec::with_capacity(54 + img as usize);
        file.extend_from_slice(b"BM");
        file.extend_from_slice(&(54 + img).to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&54u32.to_le_bytes());
        file.extend_from_slice(&40u32.to_le_bytes());
        file.extend_from_slice(&(w as i32).to_le_bytes());
        file.extend_from_slice(&(-(h as i32)).to_le_bytes());
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&32u16.to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&img.to_le_bytes());
        file.extend_from_slice(&[0; 16]);
        for y in 0..h {
            let row = std::slice::from_raw_parts((mapped.pData as *const u8).add(y * mapped.RowPitch as usize), w * 4);
            file.extend_from_slice(row);
        }
        context.Unmap(&staging, 0);
        std::fs::write(path, file)?;
    }
    Ok(())
}
