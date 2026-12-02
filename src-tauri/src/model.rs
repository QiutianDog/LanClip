use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const DISCOVERY_PORT: u16 = 44777;
pub const TRANSFER_PORT: u16 = 44778;
pub const LEGACY_MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
pub const DEFAULT_MAX_IMAGE_BYTES: u64 = 3840 * 2160 * 4;
pub const MAX_CONFIGURABLE_IMAGE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_RAW_CLIPBOARD_IMAGE_BYTES: usize = 256 * 1024 * 1024;
pub const IMAGE_PNG_CAPABILITY: &str = "img-png-bin-v1";
pub const ONLINE_TTL_MILLIS: u64 = 8_000;
pub const FILE_CHUNK_SIZE: usize = 1024 * 1024;
pub const MAX_FILE_HISTORY: usize = 30;
pub const FILE_TMP_DIR_NAME: &str = ".lanclip-tmp";

fn default_max_image_bytes() -> u64 {
    DEFAULT_MAX_IMAGE_BYTES
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum TrayIconStyle {
    #[default]
    White,
    Black,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedConfig {
    pub device_id: String,
    pub device_name: String,
    pub sync_enabled: bool,
    #[serde(default)]
    pub tray_icon_style: TrayIconStyle,
    #[serde(default = "default_max_image_bytes")]
    pub max_image_bytes: u64,
    #[serde(default)]
    pub file_receive_dir: Option<String>,
    pub peers: HashMap<String, TrustedPeer>,
    #[serde(default)]
    pub mirror_devices: HashMap<String, TrustedMirrorDevice>,
}

impl PersistedConfig {
    pub fn new() -> Self {
        let computer = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "这台电脑".into());
        Self {
            device_id: uuid::Uuid::new_v4().to_string(),
            device_name: computer,
            sync_enabled: true,
            tray_icon_style: TrayIconStyle::White,
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            file_receive_dir: None,
            peers: HashMap::new(),
            mirror_devices: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedMirrorDevice {
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub last_address: Option<String>,
    #[serde(default)]
    pub last_port: Option<u16>,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPeer {
    pub device_id: String,
    pub device_name: String,
    #[serde(default, skip_serializing)]
    pub shared_key: String,
    pub paired_at: u64,
    pub last_seen: Option<u64>,
    #[serde(default)]
    pub last_address: Option<String>,
    #[serde(default)]
    pub last_port: Option<u16>,
    #[serde(default)]
    pub file_transfer_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredDevice {
    pub device_id: String,
    pub device_name: String,
    pub address: String,
    pub port: u16,
    pub pairing: bool,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingSession {
    pub code: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferRecord {
    pub id: String,
    pub direction: String,
    pub peer_name: String,
    pub content_type: String,
    pub preview: String,
    pub byte_size: usize,
    pub created_at: u64,
    pub success: bool,
    #[serde(default)]
    pub thumbnail_data_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileTaskStatus {
    Transferring,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTransferTaskView {
    pub task_id: String,
    #[serde(default)]
    pub group_id: Option<String>,
    pub name: String,
    pub direction: String,
    pub peer_id: String,
    pub peer_name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub speed_bps: u64,
    pub status: FileTaskStatus,
    #[serde(default)]
    pub is_folder: bool,
    #[serde(default)]
    pub file_count: usize,
    #[serde(default)]
    pub completed_files: usize,
    #[serde(default)]
    pub error: Option<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTransferChild {
    pub id: String,
    pub name: String,
    pub byte_size: u64,
    pub created_at: u64,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTransferRecord {
    pub id: String,
    #[serde(default, skip_serializing)]
    pub group_key: Option<String>,
    pub name: String,
    pub direction: String,
    pub peer_name: String,
    pub byte_size: u64,
    pub created_at: u64,
    pub success: bool,
    pub is_folder: bool,
    #[serde(default)]
    pub children: Vec<FileTransferChild>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileOfferMetadata {
    pub transfer_id: String,
    pub fingerprint: String,
    pub file_name: String,
    #[serde(default)]
    pub relative_path: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub folder_name: Option<String>,
    #[serde(default)]
    pub folder_file_count: Option<usize>,
    #[serde(default)]
    pub folder_total_bytes: Option<u64>,
    pub total_size: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileOfferAck {
    pub accept: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub received_chunks: Vec<u32>,
    #[serde(default)]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCancelPayload {
    pub fingerprint: String,
    pub file_name: String,
    #[serde(default)]
    pub relative_path: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OutgoingFileSpec {
    pub source_path: std::path::PathBuf,
    pub file_name: String,
    pub relative_path: Option<String>,
    pub total_size: u64,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct OutgoingBatch {
    pub batch_id: String,
    pub name: String,
    pub is_folder: bool,
    pub folder_id: Option<String>,
    pub total_bytes: u64,
    pub files: Vec<OutgoingFileSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ClipboardContent {
    Text {
        text: String,
    },
    Image {
        width: usize,
        height: usize,
        rgba_base64: String,
    },
}

impl ClipboardContent {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Text { .. } => "text",
            Self::Image { .. } => "image",
        }
    }

    pub fn byte_size(&self) -> usize {
        match self {
            Self::Text { text } => text.len(),
            Self::Image { rgba_base64, .. } => rgba_base64.len() * 3 / 4,
        }
    }

    pub fn preview(&self) -> String {
        match self {
            Self::Text { text } => {
                let compact = text.replace(['\r', '\n'], " ");
                compact.chars().take(72).collect()
            }
            Self::Image { width, height, .. } => format!("图片 {} × {}", width, height),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryBeacon {
    pub protocol: u8,
    pub device_id: String,
    pub device_name: String,
    pub port: u16,
    pub pairing: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WireMessage {
    PairRequest {
        device_id: String,
        device_name: String,
        proof: String,
    },
    PairAccepted {
        device_id: String,
        device_name: String,
        nonce: String,
        ciphertext: String,
    },
    PairRejected {
        reason: String,
    },
    Push {
        device_id: String,
        nonce: String,
        ciphertext: String,
    },
    ImagePush {
        device_id: String,
        width: usize,
        height: usize,
        nonce: String,
        payload_len: usize,
    },
    Ping {
        device_id: String,
        nonce: String,
        ciphertext: String,
    },
    FileOffer {
        device_id: String,
        nonce: String,
        ciphertext: String,
    },
    FileOfferAck {
        nonce: String,
        ciphertext: String,
    },
    FileCancel {
        device_id: String,
        nonce: String,
        ciphertext: String,
    },
    Ack,
    Error {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    pub device_id: String,
    pub device_name: String,
    pub sync_enabled: bool,
    pub tray_icon_style: TrayIconStyle,
    pub max_image_bytes: u64,
    pub file_receive_dir: String,
    pub pairing: Option<PairingSession>,
    pub peers: Vec<PeerView>,
    pub discovered: Vec<DiscoveredDevice>,
    pub transfers: Vec<TransferRecord>,
    pub file_tasks: Vec<FileTransferTaskView>,
    pub file_transfers: Vec<FileTransferRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatus {
    pub platform: String,
    pub autostart_enabled: bool,
    pub firewall_ready: bool,
    pub secure_storage: bool,
    pub installed_mode: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorDeviceView {
    pub device_id: String,
    pub device_name: String,
    pub online: bool,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub transport: String,
    pub bound: bool,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub device_id: String,
    pub device_name: String,
    pub online: bool,
    pub address: Option<String>,
    pub paired_at: u64,
    pub last_seen: Option<u64>,
    pub file_transfer_enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_peer_from_previous_version_remains_compatible() {
        let json = r#"{
            "deviceId":"peer-1",
            "deviceName":"旧设备",
            "sharedKey":"key",
            "pairedAt":1,
            "lastSeen":null
        }"#;
        let peer: TrustedPeer = serde_json::from_str(json).unwrap();
        assert_eq!(peer.device_id, "peer-1");
        assert_eq!(peer.last_address, None);
        assert_eq!(peer.last_port, None);
    }

    #[test]
    fn trusted_peer_secret_is_never_serialized() {
        let peer = TrustedPeer {
            device_id: "peer-1".into(),
            device_name: "设备".into(),
            shared_key: "must-not-leak".into(),
            paired_at: 1,
            last_seen: None,
            last_address: None,
            last_port: None,
            file_transfer_enabled: false,
        };
        let json = serde_json::to_string(&peer).unwrap();
        assert!(!json.contains("must-not-leak"));
        assert!(!json.contains("sharedKey"));
    }

    #[test]
    fn persisted_config_defaults_tray_icon_style_to_white() {
        let json = r#"{
            "deviceId":"dev-1",
            "deviceName":"主机",
            "syncEnabled":true,
            "peers":{}
        }"#;
        let config: PersistedConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.tray_icon_style, TrayIconStyle::White);
    }

    #[test]
    fn tray_icon_style_round_trips_as_camel_case() {
        let mut config = PersistedConfig::new();
        config.tray_icon_style = TrayIconStyle::Black;
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains(r#""trayIconStyle":"black""#));
        let decoded: PersistedConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.tray_icon_style, TrayIconStyle::Black);
    }

    #[test]
    fn file_transfer_defaults_are_disabled_and_backward_compatible() {
        let peer_json = r#"{
            "deviceId":"peer-1",
            "deviceName":"旧设备",
            "pairedAt":1,
            "lastSeen":null
        }"#;
        let peer: TrustedPeer = serde_json::from_str(peer_json).unwrap();
        assert!(!peer.file_transfer_enabled);

        let config_json = r#"{
            "deviceId":"dev-1",
            "deviceName":"主机",
            "syncEnabled":true,
            "peers":{}
        }"#;
        let config: PersistedConfig = serde_json::from_str(config_json).unwrap();
        assert_eq!(config.file_receive_dir, None);
        assert_eq!(config.max_image_bytes, 3840 * 2160 * 4);
    }

    #[test]
    fn discovery_beacon_without_capabilities_remains_compatible() {
        let json = r#"{
            "protocol":1,
            "deviceId":"dev-1",
            "deviceName":"主机",
            "port":44778,
            "pairing":false
        }"#;
        let beacon: DiscoveryBeacon = serde_json::from_str(json).unwrap();
        assert_eq!(beacon.protocol, 1);
        assert!(beacon.capabilities.is_empty());
    }
}
