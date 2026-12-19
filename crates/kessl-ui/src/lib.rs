//! kessl immediate-mode UI: [egui](https://github.com/emilk/egui) drawn with Direct3D 11
//! and fed from Win32 messages. Used by the in-stream overlay and by the launcher window.

#![cfg(windows)]

pub mod app;
pub mod clipboard;
pub mod debug;
pub mod input;
pub mod painter;
pub mod style;
pub mod tray;

pub use egui;
pub use painter::Painter;
