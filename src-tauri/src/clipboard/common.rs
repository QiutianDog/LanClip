use crate::{
    crypto::content_hash,
    model::{ClipboardContent, LEGACY_MAX_IMAGE_BYTES, MAX_RAW_CLIPBOARD_IMAGE_BYTES},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use image::{
    codecs::png::{CompressionType, FilterType, PngEncoder},
    DynamicImage, ExtendedColorType, ImageEncoder, ImageFormat, RgbaImage,
};
use std::io::Cursor;

#[derive(Debug, Clone)]
pub enum ObservedClipboard {
    Text {
        text: String,
        hash: String,
    },
    Image {
        width: usize,
        height: usize,
        rgba: Vec<u8>,
        hash: String,
    },
}

impl ObservedClipboard {
    pub fn hash(&self) -> &str {
        match self {
            Self::Text { hash, .. } | Self::Image { hash, .. } => hash,
        }
    }
}

pub fn text_hash(text: &str) -> String {
    content_hash(text.as_bytes())
}

pub fn hash_image(width: usize, height: usize, bytes: &[u8]) -> String {
    let mut input = Vec::with_capacity(bytes.len() + 16);
    input.extend_from_slice(&width.to_le_bytes());
    input.extend_from_slice(&height.to_le_bytes());
    input.extend_from_slice(bytes);
    content_hash(&input)
}

pub fn observed_image(width: usize, height: usize, bytes: Vec<u8>) -> Option<ObservedClipboard> {
    if width == 0 || height == 0 || bytes.len() > MAX_RAW_CLIPBOARD_IMAGE_BYTES {
        return None;
    }
    let expected = width.checked_mul(height)?.checked_mul(4)?;
    if bytes.len() != expected {
        return None;
    }
    let hash = hash_image(width, height, &bytes);
    Some(ObservedClipboard::Image {
        width,
        height,
        rgba: bytes,
        hash,
    })
}

pub fn legacy_image_content(
    width: usize,
    height: usize,
    bytes: &[u8],
) -> Option<ClipboardContent> {
    if bytes.len() > LEGACY_MAX_IMAGE_BYTES {
        return None;
    }
    let expected = width.checked_mul(height)?.checked_mul(4)?;
    if bytes.len() != expected {
        return None;
    }
    Some(ClipboardContent::Image {
        width,
        height,
        rgba_base64: STANDARD.encode(bytes),
    })
}

pub fn encode_png_fast(width: usize, height: usize, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let expected = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "图片尺寸溢出".to_string())?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return Err("图片像素数据无效".into());
    }
    let w = u32::try_from(width).map_err(|_| "图片宽度超出范围".to_string())?;
    let h = u32::try_from(height).map_err(|_| "图片高度超出范围".to_string())?;
    let mut output = Vec::new();
    let encoder = PngEncoder::new_with_quality(&mut output, CompressionType::Fast, FilterType::Sub);
    encoder
        .write_image(rgba, w, h, ExtendedColorType::Rgba8)
        .map_err(|e| format!("PNG 编码失败：{e}"))?;
    Ok(output)
}

pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(usize, usize, Vec<u8>, String), String> {
    let image = image::load_from_memory_with_format(png_bytes, ImageFormat::Png)
        .map_err(|e| format!("PNG 解码失败：{e}"))?;
    let rgba = image.to_rgba8();
    let (width, height) = rgba.dimensions();
    let width = width as usize;
    let height = height as usize;
    let bytes = rgba.into_raw();
    let expected = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "图片尺寸溢出".to_string())?;
    if bytes.len() != expected || bytes.len() > MAX_RAW_CLIPBOARD_IMAGE_BYTES {
        return Err("解码后的图片数据无效或超过安全上限".into());
    }
    let hash = hash_image(width, height, &bytes);
    Ok((width, height, bytes, hash))
}

pub fn decode_image(content: &ClipboardContent) -> Result<(usize, usize, Vec<u8>, String), String> {
    let ClipboardContent::Image {
        width,
        height,
        rgba_base64,
    } = content
    else {
        return Err("剪贴板内容不是图片".into());
    };
    let bytes = STANDARD.decode(rgba_base64).map_err(|e| e.to_string())?;
    let expected = width.saturating_mul(*height).saturating_mul(4);
    if bytes.len() != expected || bytes.len() > LEGACY_MAX_IMAGE_BYTES {
        return Err("图片数据无效或超过 20 MB".into());
    }
    let hash = hash_image(*width, *height, &bytes);
    Ok((*width, *height, bytes, hash))
}

pub fn thumbnail_data_url_from_rgba(width: usize, height: usize, rgba: &[u8]) -> Option<String> {
    let expected = width.checked_mul(height)?.checked_mul(4)?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return None;
    }
    let rgba_img = RgbaImage::from_raw(width as u32, height as u32, rgba.to_vec())?;
    let thumbnail = DynamicImage::ImageRgba8(rgba_img).thumbnail(192, 132);
    let mut output = Cursor::new(Vec::new());
    thumbnail.write_to(&mut output, ImageFormat::Png).ok()?;
    Some(format!(
        "data:image/png;base64,{}",
        STANDARD.encode(output.into_inner())
    ))
}

pub fn thumbnail_data_url(content: &ClipboardContent) -> Option<String> {
    let ClipboardContent::Image {
        width,
        height,
        rgba_base64,
    } = content
    else {
        return None;
    };
    let bytes = STANDARD.decode(rgba_base64).ok()?;
    thumbnail_data_url_from_rgba(*width, *height, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_thumbnail_is_embedded_as_png_data_url() {
        let content = ClipboardContent::Image {
            width: 2,
            height: 2,
            rgba_base64: STANDARD.encode([
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
            ]),
        };
        let thumbnail = thumbnail_data_url(&content).unwrap();
        assert!(thumbnail.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn text_has_no_image_thumbnail() {
        assert!(thumbnail_data_url(&ClipboardContent::Text { text: "hi".into() }).is_none());
    }

    #[test]
    fn observed_image_rejects_invalid_rgba_lengths() {
        assert!(observed_image(2, 2, vec![255, 0, 0, 255]).is_none());
    }

    #[test]
    fn png_fast_encoding_round_trips_and_compresses_4k_screenshot() {
        // Synthetic 4K screenshot-like image (mostly uniform UI background + detail)
        let width = 3840usize;
        let height = 2160usize;
        let mut rgba = vec![245u8; width * height * 4];
        for row in 0..200 {
            for col in 0..800 {
                let idx = (row * width + col) * 4;
                rgba[idx] = 45;
                rgba[idx + 1] = 107;
                rgba[idx + 2] = 89;
                rgba[idx + 3] = 255;
            }
        }
        let png = encode_png_fast(width, height, &rgba).unwrap();
        assert!(png.len() < rgba.len() / 10);
        let (dec_w, dec_h, dec_rgba, _) = decode_png_to_rgba(&png).unwrap();
        assert_eq!((dec_w, dec_h), (width, height));
        assert_eq!(dec_rgba, rgba);
    }

    #[test]
    fn legacy_image_content_rejects_above_20mb_rgba() {
        let too_large = vec![0u8; LEGACY_MAX_IMAGE_BYTES + 4];
        assert!(legacy_image_content(1, LEGACY_MAX_IMAGE_BYTES / 4 + 1, &too_large).is_none());
    }
}
