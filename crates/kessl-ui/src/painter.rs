//! egui renderer for Direct3D 11: draws egui's tessellated meshes into a render target
//! (a swapchain back buffer), over whatever is already there.
//!
//! egui produces premultiplied sRGB colors; the target is a plain UNORM buffer, so blending
//! happens in gamma space, as egui expects for non-sRGB framebuffers.

use anyhow::{Context as _, Result};
use egui::epaint::textures::{TextureFilter, TexturesDelta};
use egui::epaint::{ClippedPrimitive, ImageData, Primitive, Vertex};
use egui::TextureId;
use std::collections::HashMap;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D::Fxc::*;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::{PCSTR, s};

const SHADER: &str = r#"
cbuffer Screen : register(b0) { float2 screen_size; float2 padding; };
struct VsIn { float2 pos : POSITION; float2 uv : TEXCOORD; float4 color : COLOR; };
struct PsIn { float4 pos : SV_POSITION; float2 uv : TEXCOORD; float4 color : COLOR; };
PsIn vs_main(VsIn i) {
    PsIn o;
    o.pos = float4(2.0 * i.pos.x / screen_size.x - 1.0, 1.0 - 2.0 * i.pos.y / screen_size.y, 0.0, 1.0);
    o.uv = i.uv;
    o.color = i.color;
    return o;
}
Texture2D tex : register(t0);
SamplerState samp : register(s0);
float4 ps_main(PsIn i) : SV_Target { return i.color * tex.Sample(samp, i.uv); }
"#;

struct Texture {
    texture: ID3D11Texture2D,
    srv: ID3D11ShaderResourceView,
    nearest: bool,
}

pub struct Painter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    vs: ID3D11VertexShader,
    ps: ID3D11PixelShader,
    layout: ID3D11InputLayout,
    constants: ID3D11Buffer,
    blend: ID3D11BlendState,
    raster: ID3D11RasterizerState,
    linear: ID3D11SamplerState,
    nearest: ID3D11SamplerState,
    vertices: Option<(ID3D11Buffer, usize)>,
    indices: Option<(ID3D11Buffer, usize)>,
    textures: HashMap<TextureId, Texture>,
}

fn compile(entry: PCSTR, target: PCSTR) -> Result<ID3DBlob> {
    unsafe {
        let mut blob = None;
        let mut errors = None;
        let res = D3DCompile(
            SHADER.as_ptr() as *const _,
            SHADER.len(),
            s!("egui"),
            None,
            None,
            entry,
            target,
            D3DCOMPILE_OPTIMIZATION_LEVEL3,
            0,
            &mut blob,
            Some(&mut errors),
        );
        if let Err(e) = res {
            let msg = errors
                .map(|b| {
                    let bytes = std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize());
                    String::from_utf8_lossy(bytes).into_owned()
                })
                .unwrap_or_default();
            anyhow::bail!("shader compilation failed: {e} {msg}");
        }
        blob.context("no shader blob")
    }
}

fn blob_bytes(blob: &ID3DBlob) -> &[u8] {
    unsafe { std::slice::from_raw_parts(blob.GetBufferPointer() as *const u8, blob.GetBufferSize()) }
}

impl Painter {
    pub fn new(device: &ID3D11Device) -> Result<Self> {
        unsafe {
            let context = device.GetImmediateContext()?;
            let vs_blob = compile(s!("vs_main"), s!("vs_4_0"))?;
            let ps_blob = compile(s!("ps_main"), s!("ps_4_0"))?;
            let mut vs = None;
            device.CreateVertexShader(blob_bytes(&vs_blob), None, Some(&mut vs))?;
            let mut ps = None;
            device.CreatePixelShader(blob_bytes(&ps_blob), None, Some(&mut ps))?;
            let elements = [
                D3D11_INPUT_ELEMENT_DESC {
                    SemanticName: s!("POSITION"),
                    SemanticIndex: 0,
                    Format: DXGI_FORMAT_R32G32_FLOAT,
                    InputSlot: 0,
                    AlignedByteOffset: 0,
                    InputSlotClass: D3D11_INPUT_PER_VERTEX_DATA,
                    InstanceDataStepRate: 0,
                },
                D3D11_INPUT_ELEMENT_DESC {
                    SemanticName: s!("TEXCOORD"),
                    SemanticIndex: 0,
                    Format: DXGI_FORMAT_R32G32_FLOAT,
                    InputSlot: 0,
                    AlignedByteOffset: 8,
                    InputSlotClass: D3D11_INPUT_PER_VERTEX_DATA,
                    InstanceDataStepRate: 0,
                },
                D3D11_INPUT_ELEMENT_DESC {
                    SemanticName: s!("COLOR"),
                    SemanticIndex: 0,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    InputSlot: 0,
                    AlignedByteOffset: 16,
                    InputSlotClass: D3D11_INPUT_PER_VERTEX_DATA,
                    InstanceDataStepRate: 0,
                },
            ];
            let mut layout = None;
            device.CreateInputLayout(&elements, blob_bytes(&vs_blob), Some(&mut layout))?;

            let mut constants = None;
            device.CreateBuffer(
                &D3D11_BUFFER_DESC {
                    ByteWidth: 16,
                    Usage: D3D11_USAGE_DYNAMIC,
                    BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                    CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                    ..Default::default()
                },
                None,
                Some(&mut constants),
            )?;

            let mut blend_desc = D3D11_BLEND_DESC::default();
            blend_desc.RenderTarget[0] = D3D11_RENDER_TARGET_BLEND_DESC {
                BlendEnable: true.into(),
                SrcBlend: D3D11_BLEND_ONE,
                DestBlend: D3D11_BLEND_INV_SRC_ALPHA,
                BlendOp: D3D11_BLEND_OP_ADD,
                SrcBlendAlpha: D3D11_BLEND_ONE,
                DestBlendAlpha: D3D11_BLEND_INV_SRC_ALPHA,
                BlendOpAlpha: D3D11_BLEND_OP_ADD,
                RenderTargetWriteMask: D3D11_COLOR_WRITE_ENABLE_ALL.0 as u8,
            };
            let mut blend = None;
            device.CreateBlendState(&blend_desc, Some(&mut blend))?;

            let mut raster = None;
            device.CreateRasterizerState(
                &D3D11_RASTERIZER_DESC {
                    FillMode: D3D11_FILL_SOLID,
                    CullMode: D3D11_CULL_NONE,
                    ScissorEnable: true.into(),
                    DepthClipEnable: true.into(),
                    ..Default::default()
                },
                Some(&mut raster),
            )?;

            let sampler = |filter| -> Result<ID3D11SamplerState> {
                let mut s = None;
                device.CreateSamplerState(
                    &D3D11_SAMPLER_DESC {
                        Filter: filter,
                        AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                        AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                        AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                        ComparisonFunc: D3D11_COMPARISON_ALWAYS,
                        MaxLOD: f32::MAX,
                        ..Default::default()
                    },
                    Some(&mut s),
                )?;
                Ok(s.unwrap())
            };

            Ok(Self {
                device: device.clone(),
                context,
                vs: vs.unwrap(),
                ps: ps.unwrap(),
                layout: layout.unwrap(),
                constants: constants.unwrap(),
                blend: blend.unwrap(),
                raster: raster.unwrap(),
                linear: sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR)?,
                nearest: sampler(D3D11_FILTER_MIN_MAG_MIP_POINT)?,
                vertices: None,
                indices: None,
                textures: HashMap::new(),
            })
        }
    }

    fn update_textures(&mut self, delta: &TexturesDelta) -> Result<()> {
        for (id, d) in delta.set.iter().flat_map(|(id, list)| list.iter().map(move |d| (id, d))) {
            let ImageData::Color(image) = &d.image;
            let (w, h) = (image.width() as u32, image.height() as u32);
            if w == 0 || h == 0 {
                continue;
            }
            let pixels = image.pixels();
            let bytes = unsafe { std::slice::from_raw_parts(pixels.as_ptr() as *const u8, pixels.len() * 4) };
            let nearest = d.options.magnification == TextureFilter::Nearest;
            unsafe {
                match (d.pos, self.textures.get_mut(id)) {
                    (Some([x, y]), Some(t)) => {
                        let b = D3D11_BOX {
                            left: x as u32,
                            top: y as u32,
                            front: 0,
                            right: x as u32 + w,
                            bottom: y as u32 + h,
                            back: 1,
                        };
                        self.context.UpdateSubresource(&t.texture, 0, Some(&b), bytes.as_ptr() as *const _, w * 4, 0);
                        t.nearest = nearest;
                    }
                    _ => {
                        let desc = D3D11_TEXTURE2D_DESC {
                            Width: w,
                            Height: h,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                            Usage: D3D11_USAGE_DEFAULT,
                            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                            ..Default::default()
                        };
                        let init = D3D11_SUBRESOURCE_DATA {
                            pSysMem: bytes.as_ptr() as *const _,
                            SysMemPitch: w * 4,
                            SysMemSlicePitch: 0,
                        };
                        let mut texture = None;
                        self.device.CreateTexture2D(&desc, Some(&init), Some(&mut texture))?;
                        let texture = texture.unwrap();
                        let mut srv = None;
                        self.device.CreateShaderResourceView(&texture, None, Some(&mut srv))?;
                        self.textures.insert(*id, Texture { texture, srv: srv.unwrap(), nearest });
                    }
                }
            }
        }
        Ok(())
    }

    fn upload<T: Copy>(
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        slot: &mut Option<(ID3D11Buffer, usize)>,
        bind: D3D11_BIND_FLAG,
        data: &[T],
    ) -> Result<()> {
        let bytes = std::mem::size_of_val(data).max(16);
        unsafe {
            if slot.as_ref().is_none_or(|(_, cap)| *cap < bytes) {
                let cap = bytes.next_power_of_two();
                let mut buffer = None;
                device.CreateBuffer(
                    &D3D11_BUFFER_DESC {
                        ByteWidth: cap as u32,
                        Usage: D3D11_USAGE_DYNAMIC,
                        BindFlags: bind.0 as u32,
                        CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                        ..Default::default()
                    },
                    None,
                    Some(&mut buffer),
                )?;
                *slot = Some((buffer.unwrap(), cap));
            }
            let (buffer, _) = slot.as_ref().unwrap();
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            context.Map(buffer, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))?;
            std::ptr::copy_nonoverlapping(data.as_ptr() as *const u8, mapped.pData as *mut u8, size_of_val(data));
            context.Unmap(buffer, 0);
        }
        Ok(())
    }

    /// Draws `primitives` over `target` (`size` in pixels) and applies the texture changes.
    pub fn paint(
        &mut self,
        target: &ID3D11Texture2D,
        size: (u32, u32),
        pixels_per_point: f32,
        primitives: &[ClippedPrimitive],
        delta: &TexturesDelta,
    ) -> Result<()> {
        self.update_textures(delta)?;
        let meshes: Vec<(&egui::Rect, &egui::epaint::Mesh)> = primitives
            .iter()
            .filter_map(|p| match &p.primitive {
                Primitive::Mesh(m) if !m.indices.is_empty() => Some((&p.clip_rect, m)),
                _ => None,
            })
            .collect();
        if !meshes.is_empty() && size.0 > 0 && size.1 > 0 {
            let mut vertices: Vec<Vertex> = Vec::new();
            let mut indices: Vec<u32> = Vec::new();
            let mut draws = Vec::with_capacity(meshes.len());
            for (clip, mesh) in &meshes {
                draws.push((**clip, mesh.texture_id, indices.len() as u32, mesh.indices.len() as u32, vertices.len() as i32));
                vertices.extend_from_slice(&mesh.vertices);
                indices.extend_from_slice(&mesh.indices);
            }
            Self::upload(&self.device, &self.context, &mut self.vertices, D3D11_BIND_VERTEX_BUFFER, &vertices)?;
            Self::upload(&self.device, &self.context, &mut self.indices, D3D11_BIND_INDEX_BUFFER, &indices)?;
            self.draw(target, size, pixels_per_point, &draws)?;
        }
        for id in &delta.free {
            self.textures.remove(id);
        }
        Ok(())
    }

    fn draw(
        &self,
        target: &ID3D11Texture2D,
        size: (u32, u32),
        ppp: f32,
        draws: &[(egui::Rect, TextureId, u32, u32, i32)],
    ) -> Result<()> {
        let ctx = &self.context;
        unsafe {
            let mut rtv = None;
            self.device.CreateRenderTargetView(target, None, Some(&mut rtv))?;
            let rtv = rtv.unwrap();

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            ctx.Map(&self.constants, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))?;
            let screen = [size.0 as f32 / ppp, size.1 as f32 / ppp, 0.0, 0.0];
            std::ptr::copy_nonoverlapping(screen.as_ptr(), mapped.pData as *mut f32, 4);
            ctx.Unmap(&self.constants, 0);

            let stride = size_of::<Vertex>() as u32;
            let offset = 0u32;
            let vb = self.vertices.as_ref().map(|(b, _)| b.clone());
            ctx.IASetInputLayout(&self.layout);
            ctx.IASetVertexBuffers(0, 1, Some(&vb), Some(&stride), Some(&offset));
            ctx.IASetIndexBuffer(self.indices.as_ref().map(|(b, _)| b), DXGI_FORMAT_R32_UINT, 0);
            ctx.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            ctx.VSSetShader(&self.vs, None);
            ctx.VSSetConstantBuffers(0, Some(&[Some(self.constants.clone())]));
            ctx.GSSetShader(None, None);
            ctx.PSSetShader(&self.ps, None);
            ctx.RSSetState(&self.raster);
            ctx.RSSetViewports(Some(&[D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: size.0 as f32,
                Height: size.1 as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            }]));
            ctx.OMSetBlendState(&self.blend, Some(&[0.0; 4]), u32::MAX);
            ctx.OMSetDepthStencilState(None, 0);
            ctx.OMSetRenderTargets(Some(&[Some(rtv)]), None);

            for (clip, texture, first, count, base) in draws {
                let Some(t) = self.textures.get(texture) else { continue };
                let r = RECT {
                    left: (clip.min.x * ppp).round().clamp(0.0, size.0 as f32) as i32,
                    top: (clip.min.y * ppp).round().clamp(0.0, size.1 as f32) as i32,
                    right: (clip.max.x * ppp).round().clamp(0.0, size.0 as f32) as i32,
                    bottom: (clip.max.y * ppp).round().clamp(0.0, size.1 as f32) as i32,
                };
                if r.right <= r.left || r.bottom <= r.top {
                    continue;
                }
                ctx.RSSetScissorRects(Some(&[r]));
                ctx.PSSetSamplers(0, Some(&[Some(if t.nearest { self.nearest.clone() } else { self.linear.clone() })]));
                ctx.PSSetShaderResources(0, Some(&[Some(t.srv.clone())]));
                ctx.DrawIndexed(*count, *first, *base);
            }
            // leave nothing bound to the target (swapchain resizes need it free)
            ctx.OMSetRenderTargets(None, None);
            ctx.PSSetShaderResources(0, Some(&[None]));
        }
        Ok(())
    }
}
