use super::common::ObservedClipboard;
use crate::model::ClipboardContent;

pub struct SystemClipboard;

impl SystemClipboard {
    pub fn new() -> Result<Self, String> {
        Err("LanClip 当前仅支持 Windows 和 macOS 剪贴板".into())
    }

    pub fn read(&self) -> Option<ObservedClipboard> {
        None
    }

    pub fn sequence_number(&self) -> u32 {
        0
    }

    pub fn has_image_format(&self) -> bool {
        false
    }

    pub fn write(&self, _content: &ClipboardContent) -> Result<String, String> {
        Err("当前平台暂不支持剪贴板写入".into())
    }

    pub fn write_rgba(
        &self,
        _width: usize,
        _height: usize,
        _bytes: Vec<u8>,
    ) -> Result<(), String> {
        Err("当前平台暂不支持剪贴板写入".into())
    }
}
