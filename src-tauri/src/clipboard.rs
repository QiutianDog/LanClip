mod common;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
pub use macos::SystemClipboard;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub use unsupported::SystemClipboard;
#[cfg(target_os = "windows")]
pub use windows::SystemClipboard;

pub use common::{
    decode_png_to_rgba, encode_png_fast, legacy_image_content, thumbnail_data_url,
    thumbnail_data_url_from_rgba, ObservedClipboard,
};
