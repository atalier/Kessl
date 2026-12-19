//! kessl for Android, TV and phone alike: the JNI library (`libkessl.so`) the Kotlin apps
//! drive. The session is [`kessl_client_core`]'s; video decodes in MediaCodec straight onto the
//! app's Surface; sound plays through AAudio; input comes from the app as keyboard, mouse,
//! text and gamepad events.
//!
//! Off Android only the portable parts build, so that their tests run on any machine.

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

mod nal;

#[cfg(target_os = "android")]
mod audio;
#[cfg(target_os = "android")]
mod client;
#[cfg(target_os = "android")]
mod decoder;
#[cfg(target_os = "android")]
mod input;
#[cfg(target_os = "android")]
mod jni_api;
