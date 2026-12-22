//! The JNI functions behind `app.kessl.core.Native` (android/core). A session is a pointer
//! to a [`Client`] handed to Kotlin as a `long`. Kotlin's `Session` never calls into a
//! session it has stopped, nor stops it while another call runs.

use crate::client::Client;
use jni::JNIEnv;
use jni::objects::{JClass, JIntArray, JObject, JString};
use jni::sys::{jboolean, jbyteArray, jfloat, jint, jlong, jstring, JNI_TRUE};
use ndk::native_window::NativeWindow;
use kessl_client_core::{ClientConfig, DisplaySelection, Target};
use kessl_proto::link::ShareLink;
use kessl_proto::media::VideoCodec;
use std::sync::Once;

fn client<'a>(handle: jlong) -> Option<&'a Client> {
    // SAFETY: `handle` comes from `start` and Kotlin stops using it before `stop` (see above)
    (handle != 0).then(|| unsafe { &*(handle as *const Client) })
}

fn throw(env: &mut JNIEnv, class: &str, message: &str) {
    let _ = env.throw_new(class, message);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_init(_env: JNIEnv, _class: JClass) {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let filter = tracing_subscriber::EnvFilter::new("info,quinn=warn,rustls=warn");
        let _ = tracing_subscriber::registry().with(paranoid_android::layer("kessl").with_ansi(false)).with(filter).try_init();
        std::panic::set_hook(Box::new(|info| tracing::error!("panic: {info}")));
        kessl_net::init();
        tracing::info!("Kessl native library {}", env!("CARGO_PKG_VERSION"));
    });
}

/// A share link (`kessl://…`), a one-time code (`XXXX-XXXX-XX`: found on the local network), or
/// a computer of the account the app is signed in to:
/// `{"server": <the server's /api/v1/info answer>, "token": "<app token>", "computer": <id>}`.
fn parse_target(s: &str) -> anyhow::Result<Target> {
    // a one-time code: the computer on this network that gave it
    if let Some(code) = kessl_net::lan::normalize_code(s) {
        return Ok(Target::Code(code));
    }
    if !s.starts_with('{') {
        return Ok(Target::Link(ShareLink::parse(s)?));
    }
    #[derive(serde::Deserialize)]
    struct Computer {
        server: kessl_proto::server::ServerInfo,
        token: String,
        computer: i64,
    }
    let c: Computer = serde_json::from_str(s).map_err(|e| anyhow::anyhow!("bad computer target: {e}"))?;
    Ok(Target::Computer { server: c.server, token: c.token, computer_id: c.computer })
}

/// Connects to a host (see [`parse_target`]) and shows its primary display on `surface`.
/// `codecs`: 0 H.264, 1 HEVC, in order of preference, only those this device decodes.
/// Returns the session (0 with an exception thrown if it cannot start).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_kessl_core_Native_start(
    mut env: JNIEnv,
    _class: JClass,
    link: JString,
    client_name: JString,
    codecs: JIntArray,
    bitrate_kbps: jint,
    max_fps: jint,
    input: jboolean,
    muted: jboolean,
    surface: JObject,
) -> jlong {
    let result = (|| -> anyhow::Result<Client> {
        let link: String = env.get_string(&link)?.into();
        let client_name: String = env.get_string(&client_name)?.into();
        let n = env.get_array_length(&codecs)? as usize;
        let mut ids = vec![0; n];
        env.get_int_array_region(&codecs, 0, &mut ids)?;
        let codecs = ids
            .into_iter()
            .filter_map(|id| match id {
                0 => Some(VideoCodec::H264),
                1 => Some(VideoCodec::Hevc),
                _ => None,
            })
            .collect();
        let target = parse_target(link.trim())?;
        // SAFETY: valid env and Surface for the duration of this call; the window holds its own reference
        let window = unsafe { NativeWindow::from_surface(env.get_raw().cast(), surface.as_raw().cast()) }
            .ok_or_else(|| anyhow::anyhow!("no window for this Surface"))?;
        let cfg = ClientConfig {
            target,
            client_name,
            codecs,
            bitrate_kbps: bitrate_kbps.max(1000) as u32,
            adaptive: true,
            max_fps: max_fps.max(1) as u32,
            // always asked for, so that the menu can turn it on
            audio: true,
            input: input == JNI_TRUE,
            displays: DisplaySelection::Primary,
            fullscreen: true,
            files: false,
            send_files: Vec::new(),
            record: false,
            reports: false,
        };
        tracing::info!("connecting: {:?}", cfg.target);
        Client::start(cfg, muted == JNI_TRUE, window)
    })();
    match result {
        Ok(client) => Box::into_raw(Box::new(client)) as jlong,
        Err(e) => {
            throw(&mut env, "java/lang/IllegalArgumentException", &format!("{e:#}"));
            0
        }
    }
}

/// Disconnects; returns once the decoder has let go of the Surface.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_stop(_env: JNIEnv, _class: JClass, handle: jlong) {
    if handle != 0 {
        // SAFETY: from `start`, and Kotlin calls `stop` once
        drop(unsafe { Box::from_raw(handle as *mut Client) });
    }
}

fn string_or_null(env: &mut JNIEnv, s: Option<String>) -> jstring {
    s.and_then(|s| env.new_string(s).ok()).map_or(std::ptr::null_mut(), |s| s.into_raw())
}

/// Pending events, as a JSON array (null: none).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_pollEvents(mut env: JNIEnv, _class: JClass, handle: jlong) -> jstring {
    let events = client(handle).and_then(Client::poll_events);
    string_or_null(&mut env, events)
}

/// The stream since the last call, as JSON (null: nothing on screen).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_stats(mut env: JNIEnv, _class: JClass, handle: jlong) -> jstring {
    let stats = client(handle).and_then(Client::stats);
    string_or_null(&mut env, stats)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_setBitrate(_env: JNIEnv, _class: JClass, handle: jlong, kbps: jint) {
    if let Some(c) = client(handle) {
        c.set_bitrate(kbps.max(1000) as u32);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_setMuted(_env: JNIEnv, _class: JClass, handle: jlong, muted: jboolean) {
    if let Some(c) = client(handle) {
        c.set_muted(muted == JNI_TRUE);
    }
}

/// The computers this network shows (`kessl_net::lan::discover`), as a JSON array: `name`, `ip`,
/// `code` (a one-time code waits there). Null if it cannot look. Blocks about 1.5 s.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_discover(mut env: JNIEnv, _class: JClass) -> jstring {
    let found = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(kessl_net::lan::discover()));
    let json = match found {
        Ok(found) => {
            let list: Vec<_> = found
                .iter()
                .filter(|f| !f.here)
                .map(|f| serde_json::json!({ "name": f.name, "ip": f.ip.to_string(), "code": f.code }))
                .collect();
            Some(serde_json::Value::Array(list).to_string())
        }
        Err(e) => {
            tracing::warn!("looking for computers: {e:#}");
            None
        }
    };
    string_or_null(&mut env, json)
}

/// The host pointer's shape (PNG, null: none yet).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_cursorPng(env: JNIEnv, _class: JClass, handle: jlong) -> jbyteArray {
    let Some(c) = client(handle) else { return std::ptr::null_mut() };
    let png = c.input.cursor.lock().map(|c| c.png.clone()).unwrap_or_default();
    if png.is_empty() {
        return std::ptr::null_mut();
    }
    env.byte_array_from_slice(&png).map_or(std::ptr::null_mut(), |a| a.into_raw())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_key(_env: JNIEnv, _class: JClass, handle: jlong, scancode: jint, pressed: jboolean) {
    if let Some(c) = client(handle) {
        c.input.key(scancode as u16, pressed == JNI_TRUE);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_text(mut env: JNIEnv, _class: JClass, handle: jlong, text: JString) {
    let Some(c) = client(handle) else { return };
    if let Ok(text) = env.get_string(&text) {
        c.input.text(&String::from(text));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_mouseMove(_env: JNIEnv, _class: JClass, handle: jlong, dx: jint, dy: jint) {
    if let Some(c) = client(handle) {
        let clamp = |v: jint| v.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        c.input.mouse_move(clamp(dx), clamp(dy));
    }
}

/// An absolute position on the host display, in its pixels.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_mousePosition(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    display_id: jint,
    x: jint,
    y: jint,
) {
    if let Some(c) = client(handle) {
        c.input.mouse_position(display_id as u32, x.clamp(0, i16::MAX as i32) as i16, y.clamp(0, i16::MAX as i32) as i16);
    }
}

/// `button`: 0 left, 1 right, 2 middle, 3 back (side), 4 forward (extra).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_mouseButton(_env: JNIEnv, _class: JClass, handle: jlong, button: jint, pressed: jboolean) {
    if let Some(c) = client(handle) {
        c.input.mouse_button(button as u8, pressed == JNI_TRUE);
    }
}

/// Wheel notches (positive `dy`: towards the user, scrolls down).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_mouseWheel(_env: JNIEnv, _class: JClass, handle: jlong, dx: jfloat, dy: jfloat) {
    if let Some(c) = client(handle) {
        c.input.wheel(dx, dy);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_gamepadPlug(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: jint,
    vendor_id: jint,
    product_id: jint,
) {
    if let Some(c) = client(handle) {
        c.input.gamepad_plug(id as u32, vendor_id as u16, product_id as u16);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_gamepadUnplug(_env: JNIEnv, _class: JClass, handle: jlong, id: jint) {
    if let Some(c) = client(handle) {
        c.input.gamepad_unplug(id as u32);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_gamepadButton(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: jint,
    button: jint,
    pressed: jboolean,
) {
    if let Some(c) = client(handle) {
        c.input.gamepad_button(id as u32, button as u8, pressed == JNI_TRUE);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_gamepadAxis(_env: JNIEnv, _class: JClass, handle: jlong, id: jint, axis: jint, value: jint) {
    if let Some(c) = client(handle) {
        c.input.gamepad_axis(id as u32, axis as u8, value.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_releaseAll(_env: JNIEnv, _class: JClass, handle: jlong) {
    if let Some(c) = client(handle) {
        c.input.release_all();
    }
}

/// A Linux key code (`KeyEvent.getScanCode()` of a hardware keyboard) → set 1 scancode (-1: none).
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_linuxKeyToScancode(_env: JNIEnv, _class: JClass, code: jint) -> jint {
    u16::try_from(code)
        .ok()
        .and_then(kynput::android::keycode_convert::keycode_to_scancode)
        .map_or(-1, |s| s as jint)
}

/// The QR code of `text`: its modules row by row (true: dark), a square of `sqrt(len)` sides,
/// without the quiet zone. Null (with an exception) if the text does not fit.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_kessl_core_Native_qrCode(mut env: JNIEnv, _class: JClass, text: JString) -> jni::sys::jbooleanArray {
    let result = (|| -> anyhow::Result<jni::sys::jbooleanArray> {
        let text: String = env.get_string(&text)?.into();
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)?;
        let modules: Vec<u8> = code.to_colors().into_iter().map(|c| (c == qrcode::Color::Dark) as u8).collect();
        let array = env.new_boolean_array(modules.len() as i32)?;
        env.set_boolean_array_region(&array, 0, &modules)?;
        Ok(array.into_raw())
    })();
    result.unwrap_or_else(|e| {
        throw(&mut env, "java/lang/IllegalArgumentException", &format!("{e:#}"));
        std::ptr::null_mut()
    })
}
