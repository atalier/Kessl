//! Plays the host's sound on the default output device (WASAPI shared mode, event driven,
//! converted by Windows from 48 kHz stereo float). Follows the default device when it
//! changes (headphones plugged...).

use anyhow::{Context, Result};
use kessl_client_core::audio::{AudioOutput, AudioRing, CHANNELS, SAMPLE_RATE};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Media::Audio::*;
use windows::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

pub struct Wasapi {
    /// Shared with the overlay menu.
    pub muted: Arc<AtomicBool>,
}

struct Player {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Player {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl AudioOutput for Wasapi {
    fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    fn start(&self, ring: Arc<AudioRing>) -> Result<Box<dyn Send>> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::Builder::new().name("kessl-audio-out".into()).spawn(move || {
                if unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_err() {
                    tracing::warn!("audio: COM unavailable: no sound");
                    return;
                }
                while !stop.load(Ordering::Relaxed) {
                    match play(&ring, &stop) {
                        Ok(()) => break,
                        Err(e) if e.downcast_ref::<windows::core::Error>().is_some_and(|e| e.code() == AUDCLNT_E_DEVICE_INVALIDATED) => {
                            tracing::info!("audio: the output device changed");
                        }
                        Err(e) => {
                            tracing::warn!("audio output: {e:#}");
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
                unsafe { CoUninitialize() };
            })?
        };
        Ok(Box::new(Player { stop, thread: Some(thread) }))
    }
}

/// Plays on the current default device until stopped (Ok) or the device fails.
fn play(ring: &AudioRing, stop: &AtomicBool) -> Result<()> {
    unsafe {
        let devices: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
        let device = devices.GetDefaultAudioEndpoint(eRender, eConsole).context("no output device")?;
        let client: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
        let format = WAVEFORMATEX {
            wFormatTag: 3, // WAVE_FORMAT_IEEE_FLOAT
            nChannels: CHANNELS as u16,
            nSamplesPerSec: SAMPLE_RATE,
            nAvgBytesPerSec: SAMPLE_RATE * CHANNELS as u32 * 4,
            nBlockAlign: CHANNELS as u16 * 4,
            wBitsPerSample: 32,
            cbSize: 0,
        };
        client.Initialize(
            AUDCLNT_SHAREMODE_SHARED,
            AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
            200_000, // 20 ms (100 ns units): what the device holds beyond the ring
            0,
            &format,
            None,
        )?;
        let event = CreateEventW(None, false, false, None)?;
        struct Event(HANDLE);
        impl Drop for Event {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
        let event = Event(event);
        client.SetEventHandle(event.0)?;
        let render: IAudioRenderClient = client.GetService()?;
        let size = client.GetBufferSize()?;
        client.Start()?;
        tracing::info!("audio: playing the host's sound ({} ms device buffer)", size * 1000 / SAMPLE_RATE);
        let result = (|| -> Result<()> {
            while !stop.load(Ordering::Relaxed) {
                if WaitForSingleObject(event.0, 200) != WAIT_OBJECT_0 {
                    continue;
                }
                let free = size - client.GetCurrentPadding()?;
                if free == 0 {
                    continue;
                }
                let data = render.GetBuffer(free)?;
                let out = std::slice::from_raw_parts_mut(data as *mut f32, free as usize * CHANNELS);
                ring.pull(out);
                render.ReleaseBuffer(free, 0)?;
            }
            Ok(())
        })();
        let _ = client.Stop();
        result
    }
}
