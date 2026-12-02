use crate::model::{
    AppSnapshot, DiscoveredDevice, FileTransferChild, FileTransferRecord, FileTransferTaskView,
    OutgoingBatch, PairingSession, PeerView, PersistedConfig, TransferRecord, MAX_FILE_HISTORY,
    ONLINE_TTL_MILLIS,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct FileTaskHandle {
    pub paused: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
    pub worker_running: Arc<AtomicBool>,
    pub peer_id: String,
    pub batch: OutgoingBatch,
    pub completed_files: HashSet<usize>,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub default_receive_dir: PathBuf,
    pub config: PersistedConfig,
    pub discovered: HashMap<String, DiscoveredDevice>,
    pub pairing: Option<PairingSession>,
    pub transfers: VecDeque<TransferRecord>,
    pub file_transfers: VecDeque<FileTransferRecord>,
    pub file_tasks: HashMap<String, FileTransferTaskView>,
    pub file_handles: HashMap<String, FileTaskHandle>,
    pub folder_receive_roots: HashMap<(String, String, String), String>,
    pub active_temp_keys: HashSet<String>,
    pub peer_image_v2_support: HashMap<String, bool>,
    pub last_observed_hash: Option<String>,
    pub last_remote_hash: Option<String>,
}

pub fn resolve_system_download_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    let home = std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    #[cfg(not(target_os = "windows"))]
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);

    home.map(|dir| dir.join("Downloads"))
        .unwrap_or_else(std::env::temp_dir)
}

impl AppState {
    #[cfg(test)]
    pub fn load(config_path: PathBuf) -> Result<Self, String> {
        Self::load_with_download_dir(config_path, resolve_system_download_dir())
    }

    pub fn load_with_download_dir(
        config_path: PathBuf,
        default_receive_dir: PathBuf,
    ) -> Result<Self, String> {
        let mut config = fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_else(PersistedConfig::new);
        crate::secrets::load_and_migrate(&mut config)?;
        let state = Self {
            config_path,
            default_receive_dir,
            config,
            discovered: HashMap::new(),
            pairing: None,
            transfers: VecDeque::new(),
            file_transfers: VecDeque::new(),
            file_tasks: HashMap::new(),
            file_handles: HashMap::new(),
            folder_receive_roots: HashMap::new(),
            active_temp_keys: HashSet::new(),
            peer_image_v2_support: HashMap::new(),
            last_observed_hash: None,
            last_remote_hash: None,
        };
        state.save()?;
        Ok(state)
    }

    pub fn resolved_file_receive_dir(&self) -> PathBuf {
        self.config
            .file_receive_dir
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_receive_dir.clone())
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.config_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&self.config).map_err(|e| e.to_string())?;
        fs::write(&self.config_path, json).map_err(|e| e.to_string())
    }

    pub fn clean_expired(&mut self) {
        let now = now_millis();
        if self
            .pairing
            .as_ref()
            .is_some_and(|session| session.expires_at <= now)
        {
            self.pairing = None;
        }
        self.discovered
            .retain(|_, device| now.saturating_sub(device.last_seen) < 15_000);
    }

    pub fn snapshot(&mut self) -> AppSnapshot {
        self.clean_expired();
        let now = now_millis();
        let mut peers: Vec<_> = self
            .config
            .peers
            .values()
            .map(|peer| {
                let discovered = self.discovered.get(&peer.device_id);
                let recently_seen = peer
                    .last_seen
                    .is_some_and(|seen| now.saturating_sub(seen) < ONLINE_TTL_MILLIS);
                PeerView {
                    device_id: peer.device_id.clone(),
                    device_name: peer.device_name.clone(),
                    online: discovered.is_some_and(|device| {
                        now.saturating_sub(device.last_seen) < ONLINE_TTL_MILLIS
                    }) || recently_seen,
                    address: discovered
                        .map(|device| device.address.clone())
                        .or_else(|| peer.last_address.clone()),
                    paired_at: peer.paired_at,
                    last_seen: discovered.map(|device| device.last_seen).or(peer.last_seen),
                    file_transfer_enabled: peer.file_transfer_enabled,
                }
            })
            .collect();
        peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then(a.device_name.cmp(&b.device_name))
        });

        let mut discovered: Vec<_> = self
            .discovered
            .values()
            .filter(|device| !self.config.peers.contains_key(&device.device_id))
            .cloned()
            .collect();
        discovered.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        let mut file_tasks: Vec<_> = self.file_tasks.values().cloned().collect();
        file_tasks.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));

        AppSnapshot {
            device_id: self.config.device_id.clone(),
            device_name: self.config.device_name.clone(),
            sync_enabled: self.config.sync_enabled,
            tray_icon_style: self.config.tray_icon_style,
            max_image_bytes: self.config.max_image_bytes,
            file_receive_dir: self.resolved_file_receive_dir().to_string_lossy().into_owned(),
            pairing: self.pairing.clone(),
            peers,
            discovered,
            transfers: self.transfers.iter().cloned().collect(),
            file_tasks,
            file_transfers: self.file_transfers.iter().cloned().collect(),
        }
    }

    pub fn add_transfer(&mut self, transfer: TransferRecord) {
        self.transfers.push_front(transfer);
        self.transfers.truncate(30);
    }

    pub fn add_file_transfer(&mut self, record: FileTransferRecord) {
        self.file_transfers.push_front(record);
        self.file_transfers.truncate(MAX_FILE_HISTORY);
    }

    pub fn upsert_file_task(&mut self, task: FileTransferTaskView) {
        self.file_tasks.insert(task.task_id.clone(), task);
    }

    pub fn remove_file_task(&mut self, task_id: &str) {
        self.file_tasks.remove(task_id);
    }

    pub fn record_folder_file_result(
        &mut self,
        group_key: &str,
        folder_name: &str,
        direction: &str,
        peer_name: &str,
        child: FileTransferChild,
    ) {
        if let Some(position) = self
            .file_transfers
            .iter()
            .position(|record| record.is_folder && record.group_key.as_deref() == Some(group_key))
        {
            let mut existing = self.file_transfers.remove(position).expect("checked index");
            if let Some(existing_child) = existing
                .children
                .iter_mut()
                .find(|item| item.id == child.id || item.name == child.name)
            {
                *existing_child = child.clone();
            } else {
                existing.children.push(child.clone());
            }
            existing.byte_size = existing.children.iter().map(|item| item.byte_size).sum();
            existing.created_at = existing.created_at.max(child.created_at);
            existing.success = existing.children.iter().all(|item| item.success);
            self.file_transfers.push_front(existing);
            return;
        }

        self.add_file_transfer(FileTransferRecord {
            id: uuid::Uuid::new_v4().to_string(),
            group_key: Some(group_key.to_string()),
            name: folder_name.to_string(),
            direction: direction.to_string(),
            peer_name: peer_name.to_string(),
            byte_size: child.byte_size,
            created_at: child.created_at,
            success: child.success,
            is_folder: true,
            children: vec![child],
        });
    }

    pub fn clear_file_history(&mut self) {
        self.file_transfers.clear();
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileTransferChild, FileTransferRecord, TransferRecord};

    #[test]
    fn file_history_caps_at_30_and_isolates_clipboard_history() {
        let temp_dir = std::env::temp_dir().join(format!("lanclip-state-test-{}", uuid::Uuid::new_v4()));
        let mut state = AppState::load(temp_dir.join("config.json")).unwrap();

        state.add_transfer(TransferRecord {
            id: "clip-1".into(),
            direction: "sent".into(),
            peer_name: "Peer".into(),
            content_type: "text".into(),
            preview: "hello".into(),
            byte_size: 5,
            created_at: 1,
            success: true,
            thumbnail_data_url: None,
        });

        state.record_folder_file_result(
            "sent:peer-1:folder-1",
            "Docs",
            "sent",
            "Peer",
            FileTransferChild {
                id: "child-1".into(),
                name: "a.txt".into(),
                byte_size: 100,
                created_at: 10,
                success: true,
            },
        );
        state.record_folder_file_result(
            "sent:peer-1:folder-1",
            "Docs",
            "sent",
            "Peer",
            FileTransferChild {
                id: "child-2".into(),
                name: "sub/b.txt".into(),
                byte_size: 200,
                created_at: 11,
                success: true,
            },
        );
        assert_eq!(state.file_transfers.len(), 1);
        assert_eq!(state.file_transfers[0].children.len(), 2);
        assert_eq!(state.file_transfers[0].byte_size, 300);

        for i in 0..30 {
            state.add_file_transfer(FileTransferRecord {
                id: format!("file-{i}"),
                group_key: None,
                name: format!("file-{i}.bin"),
                direction: "sent".into(),
                peer_name: "Peer".into(),
                byte_size: 10,
                created_at: 100 + i as u64,
                success: true,
                is_folder: false,
                children: Vec::new(),
            });
        }

        assert_eq!(state.file_transfers.len(), 30);
        assert!(!state.file_transfers.iter().any(|r| r.is_folder));
        assert_eq!(state.transfers.len(), 1);

        state.clear_file_history();
        assert!(state.file_transfers.is_empty());
        assert_eq!(state.transfers.len(), 1);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn resolved_file_receive_dir_falls_back_to_default_when_blank() {
        let temp_dir = std::env::temp_dir().join(format!("lanclip-dir-test-{}", uuid::Uuid::new_v4()));
        let default_dir = temp_dir.join("Downloads");
        let mut state =
            AppState::load_with_download_dir(temp_dir.join("config.json"), default_dir.clone())
                .unwrap();

        assert_eq!(state.resolved_file_receive_dir(), default_dir);

        state.config.file_receive_dir = Some("   ".into());
        assert_eq!(state.resolved_file_receive_dir(), default_dir);

        let custom_dir = temp_dir.join("CustomFiles");
        state.config.file_receive_dir = Some(format!(" {} ", custom_dir.display()));
        assert_eq!(state.resolved_file_receive_dir(), custom_dir);

        let _ = fs::remove_dir_all(temp_dir);
    }
}
