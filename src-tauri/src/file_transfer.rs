use crate::{
    crypto::{decode_key, decrypt, decrypt_bytes, encrypt, encrypt_bytes},
    model::{
        FileCancelPayload, FileOfferAck, FileOfferMetadata, FileTaskStatus, FileTransferChild,
        FileTransferRecord, FileTransferTaskView, OutgoingBatch, OutgoingFileSpec, WireMessage,
        FILE_CHUNK_SIZE, FILE_TMP_DIR_NAME,
    },
    network::{read_frame, remember_peer_endpoint, resolve_peer_endpoint, write_frame, SharedState},
    state::{now_millis, FileTaskHandle},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const MAX_CHUNK_FRAME_BYTES: usize = FILE_CHUNK_SIZE * 4 + 1024;
const FINGERPRINT_SAMPLE_BYTES: usize = 64 * 1024;
const STALE_TEMP_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResumeMeta {
    fingerprint: String,
    file_name: String,
    #[serde(default)]
    relative_path: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    total_size: u64,
    chunk_size: u32,
    total_chunks: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferOutcome {
    Completed,
    Paused,
    Cancelled,
}

pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("无效的相对路径".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("不允许绝对路径".into());
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return Err("不允许包含盘符的路径".into());
    }

    let mut clean = PathBuf::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
            return Err("检测到非法路径段".into());
        }
        clean.push(segment);
    }
    if clean.as_os_str().is_empty() {
        return Err("无效的相对路径".into());
    }
    Ok(clean)
}

pub fn sanitize_single_name(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return fallback.to_string();
    }
    trimmed.to_string()
}

pub fn unique_dest_path(target: &Path) -> PathBuf {
    if fs::symlink_metadata(target).is_err() {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    let stem = target
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("file");
    let ext = target.extension().and_then(|value| value.to_str());

    for index in 1..100_000 {
        let candidate_name = match ext {
            Some(ext) if !ext.is_empty() => format!("{stem} ({index}).{ext}"),
            _ => format!("{stem} ({index})"),
        };
        let candidate = parent.join(candidate_name);
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    parent.join(format!("{stem}-{}", uuid::Uuid::new_v4()))
}

pub fn unique_folder_root(receive_dir: &Path, folder_name: &str) -> String {
    let clean = sanitize_single_name(folder_name, "folder");
    if fs::symlink_metadata(receive_dir.join(&clean)).is_err() {
        return clean;
    }
    for index in 1..100_000 {
        let candidate = format!("{clean} ({index})");
        if fs::symlink_metadata(receive_dir.join(&candidate)).is_err() {
            return candidate;
        }
    }
    format!("{clean}-{}", uuid::Uuid::new_v4())
}

pub fn compute_file_fingerprint(path: &Path) -> Result<(u64, String), String> {
    let metadata = fs::metadata(path).map_err(|e| format!("读取文件信息失败：{e}"))?;
    if !metadata.is_file() {
        return Err("目标不是普通文件".into());
    }
    let total_size = metadata.len();
    let mtime_secs = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    let mut file = File::open(path).map_err(|e| format!("打开文件失败：{e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(total_size.to_le_bytes());
    hasher.update(mtime_secs.to_le_bytes());

    if total_size <= (FINGERPRINT_SAMPLE_BYTES * 3) as u64 {
        let mut buffer = vec![0u8; total_size as usize];
        file.read_exact(&mut buffer)
            .map_err(|e| format!("读取文件指纹失败：{e}"))?;
        hasher.update(&buffer);
    } else {
        let mut buffer = vec![0u8; FINGERPRINT_SAMPLE_BYTES];
        file.read_exact(&mut buffer)
            .map_err(|e| format!("读取文件头指纹失败：{e}"))?;
        hasher.update(&buffer);

        let mid_offset = (total_size / 2).saturating_sub((FINGERPRINT_SAMPLE_BYTES / 2) as u64);
        file.seek(SeekFrom::Start(mid_offset))
            .map_err(|e| format!("定位文件中间指纹失败：{e}"))?;
        file.read_exact(&mut buffer)
            .map_err(|e| format!("读取文件中间指纹失败：{e}"))?;
        hasher.update(&buffer);

        let tail_offset = total_size.saturating_sub(FINGERPRINT_SAMPLE_BYTES as u64);
        file.seek(SeekFrom::Start(tail_offset))
            .map_err(|e| format!("定位文件尾指纹失败：{e}"))?;
        file.read_exact(&mut buffer)
            .map_err(|e| format!("读取文件尾指纹失败：{e}"))?;
        hasher.update(&buffer);
    }

    Ok((total_size, format!("{:x}", hasher.finalize())))
}

pub fn collect_transfer_batches(paths: &[PathBuf]) -> Result<Vec<OutgoingBatch>, String> {
    let mut batches = Vec::new();
    for path in paths {
        let metadata = fs::symlink_metadata(path)
            .map_err(|e| format!("无法访问路径 {}：{e}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_file() {
            let file_name = path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| format!("无效的文件名：{}", path.display()))?
                .to_string();
            let (total_size, fingerprint) = compute_file_fingerprint(path)?;
            batches.push(OutgoingBatch {
                batch_id: uuid::Uuid::new_v4().to_string(),
                name: file_name.clone(),
                is_folder: false,
                folder_id: None,
                total_bytes: total_size,
                files: vec![OutgoingFileSpec {
                    source_path: path.clone(),
                    file_name,
                    relative_path: None,
                    total_size,
                    fingerprint,
                }],
            });
        } else if metadata.is_dir() {
            let folder_name = path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| format!("无效的文件夹名：{}", path.display()))?
                .to_string();
            let mut collected = Vec::new();
            collect_dir_recursive(path, Path::new(""), &mut collected)?;
            if collected.is_empty() {
                continue;
            }
            collected.sort_by(|a, b| a.0.cmp(&b.0));

            let mut files = Vec::with_capacity(collected.len());
            let mut total_bytes = 0u64;
            for (rel_str, file_path) in collected {
                let file_name = file_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("file")
                    .to_string();
                let (total_size, fingerprint) = compute_file_fingerprint(&file_path)?;
                total_bytes = total_bytes.saturating_add(total_size);
                files.push(OutgoingFileSpec {
                    source_path: file_path,
                    file_name,
                    relative_path: Some(rel_str),
                    total_size,
                    fingerprint,
                });
            }

            let folder_id = uuid::Uuid::new_v4().to_string();
            batches.push(OutgoingBatch {
                batch_id: folder_id.clone(),
                name: folder_name,
                is_folder: true,
                folder_id: Some(folder_id),
                total_bytes,
                files,
            });
        }
    }

    if batches.is_empty() {
        return Err("没有可发送的文件（空文件夹或无效路径）".into());
    }
    Ok(batches)
}

fn collect_dir_recursive(
    root: &Path,
    rel_prefix: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(root)
        .map_err(|e| format!("读取文件夹 {} 失败：{e}", root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("遍历文件夹失败：{e}"))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == FILE_TMP_DIR_NAME {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取文件属性 {} 失败：{e}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let next_rel = rel_prefix.join(name_str);
        if metadata.is_dir() {
            collect_dir_recursive(&path, &next_rel, out)?;
        } else if metadata.is_file() {
            let rel_posix = next_rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, path));
        }
    }
    Ok(())
}

pub fn cleanup_stale_temp_files(receive_dir: &Path) {
    let tmp_dir = receive_dir.join(FILE_TMP_DIR_NAME);
    let Ok(entries) = fs::read_dir(&tmp_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if now
            .duration_since(modified)
            .is_ok_and(|age| age.as_secs() > STALE_TEMP_TTL_SECS)
        {
            let _ = fs::remove_file(path);
        }
    }
}

fn temp_key(sender_device_id: &str, fingerprint: &str, rel_or_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sender_device_id.as_bytes());
    hasher.update(b":");
    hasher.update(fingerprint.as_bytes());
    hasher.update(b":");
    hasher.update(rel_or_name.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..32].to_string()
}

fn temp_paths(receive_dir: &Path, key: &str) -> (PathBuf, PathBuf, PathBuf) {
    let tmp_dir = receive_dir.join(FILE_TMP_DIR_NAME);
    (
        tmp_dir.join(format!("{key}.part")),
        tmp_dir.join(format!("{key}.meta.json")),
        tmp_dir.join(format!("{key}.idx")),
    )
}

fn expected_chunk_len(total_size: u64, chunk_size: u32, chunk_index: u32) -> usize {
    let start = chunk_index as u64 * chunk_size as u64;
    let remaining = total_size.saturating_sub(start);
    remaining.min(chunk_size as u64) as usize
}

fn read_idx_set(idx_path: &Path, total_chunks: u32) -> HashSet<u32> {
    let mut set = HashSet::new();
    let Ok(bytes) = fs::read(idx_path) else {
        return set;
    };
    for chunk in bytes.chunks_exact(4) {
        let idx = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if idx < total_chunks {
            set.insert(idx);
        }
    }
    set
}

fn move_temp_to_dest(part_path: &Path, dest_path: &Path) -> Result<(), String> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败：{e}"))?;
    }
    if fs::rename(part_path, dest_path).is_ok() {
        return Ok(());
    }
    fs::copy(part_path, dest_path).map_err(|e| format!("写入目标文件失败：{e}"))?;
    let _ = fs::remove_file(part_path);
    Ok(())
}

pub async fn handle_file_offer(
    mut stream: TcpStream,
    remote_address: SocketAddr,
    state: SharedState,
    device_id: String,
    nonce: String,
    ciphertext: String,
) -> Result<(), String> {
    let (key, peer_name, receive_dir) = {
        let state = state.read().await;
        let Some(peer) = state.config.peers.get(&device_id) else {
            let _ = write_frame(
                &mut stream,
                &WireMessage::Error {
                    reason: "设备未受信任".into(),
                },
            )
            .await;
            return Ok(());
        };
        (
            decode_key(&peer.shared_key)?,
            peer.device_name.clone(),
            state.resolved_file_receive_dir(),
        )
    };

    let plaintext = decrypt(&key, &nonce, &ciphertext)?;
    let offer: FileOfferMetadata =
        serde_json::from_slice(&plaintext).map_err(|e| format!("解析文件请求失败：{e}"))?;

    if offer.chunk_size == 0 || offer.chunk_size as usize > FILE_CHUNK_SIZE * 4 {
        let _ = write_encrypted_offer_ack(
            &mut stream,
            &key,
            FileOfferAck {
                accept: false,
                reason: Some("不支持的分片大小".into()),
                received_chunks: Vec::new(),
                completed: false,
            },
        )
        .await;
        return Ok(());
    }

    let expected_chunks = if offer.total_size == 0 {
        0
    } else {
        offer.total_size.div_ceil(offer.chunk_size as u64)
    };
    if expected_chunks != offer.total_chunks as u64 {
        let _ = write_encrypted_offer_ack(
            &mut stream,
            &key,
            FileOfferAck {
                accept: false,
                reason: Some("文件分片总数校验失败".into()),
                received_chunks: Vec::new(),
                completed: false,
            },
        )
        .await;
        return Ok(());
    }

    let rel_key = match offer.relative_path.as_deref() {
        Some(raw_rel) => {
            let clean = match sanitize_relative_path(raw_rel) {
                Ok(path) => path,
                Err(reason) => {
                    let _ = write_encrypted_offer_ack(
                        &mut stream,
                        &key,
                        FileOfferAck {
                            accept: false,
                            reason: Some(reason),
                            received_chunks: Vec::new(),
                            completed: false,
                        },
                    )
                    .await;
                    return Ok(());
                }
            };
            clean.to_string_lossy().into_owned()
        }
        None => sanitize_single_name(&offer.file_name, "file"),
    };

    let receive_dir_clone = receive_dir.clone();
    let prepare_dir = tokio::task::spawn_blocking(move || {
        fs::create_dir_all(&receive_dir_clone)?;
        fs::create_dir_all(receive_dir_clone.join(FILE_TMP_DIR_NAME))
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Err(err) = prepare_dir {
        let _ = write_encrypted_offer_ack(
            &mut stream,
            &key,
            FileOfferAck {
                accept: false,
                reason: Some(format!("接收目录不可写：{err}")),
                received_chunks: Vec::new(),
                completed: false,
            },
        )
        .await;
        return Ok(());
    }

    {
        let mut guard = state.write().await;
        let endpoint_changed = remember_peer_endpoint(
            &mut guard,
            &device_id,
            &peer_name,
            remote_address.ip().to_string(),
            crate::model::TRANSFER_PORT,
        );
        if endpoint_changed {
            let _ = guard.save();
        }
    }

    // Handle 0-byte files immediately.
    if offer.total_size == 0 {
        let dest_path = resolve_final_destination(&state, &device_id, &receive_dir, &offer).await?;
        let dest_clone = dest_path.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = dest_clone.parent() {
                fs::create_dir_all(parent)?;
            }
            File::create(dest_clone).map(|_| ())
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("创建空文件失败：{e}"))?;

        write_encrypted_offer_ack(
            &mut stream,
            &key,
            FileOfferAck {
                accept: true,
                reason: None,
                received_chunks: Vec::new(),
                completed: true,
            },
        )
        .await?;
        record_received_history(&state, &device_id, &peer_name, &offer).await;
        advance_recv_task_on_file_done(&state, &device_id, &receive_dir, &offer).await;
        let _ = write_frame(&mut stream, &WireMessage::Ack).await;
        return Ok(());
    }

    let key_hash = temp_key(&device_id, &offer.fingerprint, &rel_key);
    {
        let mut guard = state.write().await;
        if !guard.active_temp_keys.insert(key_hash.clone()) {
            let _ = write_encrypted_offer_ack(
                &mut stream,
                &key,
                FileOfferAck {
                    accept: false,
                    reason: Some("相同文件正在接收中，请勿重复并发发送".into()),
                    received_chunks: Vec::new(),
                    completed: false,
                },
            )
            .await;
            return Ok(());
        }
    }

    let result = receive_non_empty_file(
        &mut stream,
        &state,
        &device_id,
        &peer_name,
        &key,
        &receive_dir,
        &offer,
        &key_hash,
    )
    .await;

    state.write().await.active_temp_keys.remove(&key_hash);
    result
}

#[allow(clippy::too_many_arguments)]
async fn receive_non_empty_file(
    stream: &mut TcpStream,
    state: &SharedState,
    device_id: &str,
    peer_name: &str,
    key: &[u8; 32],
    receive_dir: &Path,
    offer: &FileOfferMetadata,
    key_hash: &str,
) -> Result<(), String> {
    let (part_path, meta_path, idx_path) = temp_paths(receive_dir, key_hash);

    let meta_path_clone = meta_path.clone();
    let part_path_clone = part_path.clone();
    let idx_path_clone = idx_path.clone();
    let offer_clone = offer.clone();
    let mut received_set: HashSet<u32> = tokio::task::spawn_blocking(move || {
        let existing_ok = fs::read_to_string(&meta_path_clone)
            .ok()
            .and_then(|raw| serde_json::from_str::<ResumeMeta>(&raw).ok())
            .is_some_and(|meta| {
                meta.fingerprint == offer_clone.fingerprint
                    && meta.total_size == offer_clone.total_size
                    && meta.chunk_size == offer_clone.chunk_size
                    && meta.total_chunks == offer_clone.total_chunks
                    && fs::metadata(&part_path_clone)
                        .is_ok_and(|m| m.len() == offer_clone.total_size)
            });

        if existing_ok {
            Ok::<HashSet<u32>, String>(read_idx_set(&idx_path_clone, offer_clone.total_chunks))
        } else {
            let meta = ResumeMeta {
                fingerprint: offer_clone.fingerprint.clone(),
                file_name: offer_clone.file_name.clone(),
                relative_path: offer_clone.relative_path.clone(),
                folder_id: offer_clone.folder_id.clone(),
                total_size: offer_clone.total_size,
                chunk_size: offer_clone.chunk_size,
                total_chunks: offer_clone.total_chunks,
            };
            let json = serde_json::to_string(&meta).map_err(|e| e.to_string())?;
            fs::write(&meta_path_clone, json).map_err(|e| e.to_string())?;
            let part = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&part_path_clone)
                .map_err(|e| format!("创建临时分片文件失败：{e}"))?;
            part.set_len(offer_clone.total_size)
                .map_err(|e| format!("预分配临时文件失败：{e}"))?;
            let _ = File::create(&idx_path_clone);
            Ok(HashSet::new())
        }
    })
    .await
    .map_err(|e| e.to_string())??;

    // Already had all chunks on disk before finalization.
    if received_set.len() == offer.total_chunks as usize {
        let dest_path = resolve_final_destination(state, device_id, receive_dir, offer).await?;
        let part_clone = part_path.clone();
        let meta_clone = meta_path.clone();
        let idx_clone = idx_path.clone();
        let total_size = offer.total_size;
        tokio::task::spawn_blocking(move || {
            let len = fs::metadata(&part_clone)
                .map_err(|e| format!("校验临时文件失败：{e}"))?
                .len();
            if len != total_size {
                return Err("临时文件大小不一致".to_string());
            }
            move_temp_to_dest(&part_clone, &dest_path)?;
            let _ = fs::remove_file(&meta_clone);
            let _ = fs::remove_file(&idx_clone);
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;

        write_encrypted_offer_ack(
            stream,
            key,
            FileOfferAck {
                accept: true,
                reason: None,
                received_chunks: (0..offer.total_chunks).collect(),
                completed: true,
            },
        )
        .await?;
        record_received_history(state, device_id, peer_name, offer).await;
        advance_recv_task_on_file_done(state, device_id, receive_dir, offer).await;
        let _ = write_frame(stream, &WireMessage::Ack).await;
        return Ok(());
    }

    let mut received_vec: Vec<u32> = received_set.iter().copied().collect();
    received_vec.sort_unstable();
    let initial_bytes: u64 = received_set
        .iter()
        .map(|&idx| expected_chunk_len(offer.total_size, offer.chunk_size, idx) as u64)
        .sum();

    write_encrypted_offer_ack(
        stream,
        key,
        FileOfferAck {
            accept: true,
            reason: None,
            received_chunks: received_vec,
            completed: false,
        },
    )
    .await?;

    let recv_task_id = format!(
        "recv:{}:{}",
        device_id,
        offer.folder_id.as_deref().unwrap_or(&offer.transfer_id)
    );
    let task_total_bytes = offer.folder_total_bytes.unwrap_or(offer.total_size);
    let task_name = offer
        .folder_name
        .as_deref()
        .map(|name| sanitize_single_name(name, "文件夹"))
        .unwrap_or_else(|| sanitize_single_name(&offer.file_name, "file"));
    let task_is_folder = offer.folder_id.is_some();
    let task_file_count = offer.folder_file_count.unwrap_or(1);

    {
        let mut guard = state.write().await;
        let (history_files, history_bytes) = offer
            .folder_id
            .as_deref()
            .and_then(|folder_id| {
                let group_key = format!("received:{device_id}:{folder_id}");
                guard
                    .file_transfers
                    .iter()
                    .find(|record| {
                        record.is_folder && record.group_key.as_deref() == Some(&group_key)
                    })
                    .map(|record| (record.children.len(), record.byte_size))
            })
            .unwrap_or((0, 0));

        let (base_bytes, completed_files) = guard
            .file_tasks
            .get(&recv_task_id)
            .map(|task| (task.transferred_bytes, task.completed_files))
            .unwrap_or((history_bytes, history_files));

        guard.upsert_file_task(FileTransferTaskView {
            task_id: recv_task_id.clone(),
            group_id: offer.folder_id.clone(),
            name: task_name.clone(),
            direction: "received".into(),
            peer_id: device_id.to_string(),
            peer_name: peer_name.to_string(),
            total_bytes: task_total_bytes,
            transferred_bytes: base_bytes.max(history_bytes.saturating_add(initial_bytes)),
            speed_bps: 0,
            status: FileTaskStatus::Transferring,
            is_folder: task_is_folder,
            file_count: task_file_count,
            completed_files,
            error: None,
            updated_at: now_millis(),
        });
    }

    let loop_result = receive_chunk_loop(
        stream,
        state,
        key,
        offer,
        &recv_task_id,
        task_is_folder,
        &part_path,
        &idx_path,
        &mut received_set,
        initial_bytes,
    )
    .await;

    let stream_completed = match loop_result {
        Ok(completed) => completed,
        Err(err) => {
            remove_recv_task_if_idle(state, &recv_task_id).await;
            return Err(err);
        }
    };

    if !stream_completed || received_set.len() != offer.total_chunks as usize {
        // Interrupted or paused: keep .part/.meta.json/.idx for resume, clear transient UI row.
        remove_recv_task_if_idle(state, &recv_task_id).await;
        return Ok(());
    }

    let dest_path = resolve_final_destination(state, device_id, receive_dir, offer).await?;
    let part_clone = part_path.clone();
    let meta_clone = meta_path.clone();
    let idx_clone = idx_path.clone();
    let total_size = offer.total_size;
    let finalize_res = tokio::task::spawn_blocking(move || {
        let len = fs::metadata(&part_clone)
            .map_err(|e| format!("校验接收文件失败：{e}"))?
            .len();
        if len != total_size {
            return Err("接收文件长度校验失败".to_string());
        }
        move_temp_to_dest(&part_clone, &dest_path)?;
        let _ = fs::remove_file(&meta_clone);
        let _ = fs::remove_file(&idx_clone);
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string());

    match finalize_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) | Err(err) => {
            remove_recv_task_if_idle(state, &recv_task_id).await;
            return Err(err);
        }
    }

    record_received_history(state, device_id, peer_name, offer).await;
    advance_recv_task_on_file_done(state, device_id, receive_dir, offer).await;
    write_frame(stream, &WireMessage::Ack)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn receive_chunk_loop(
    stream: &mut TcpStream,
    state: &SharedState,
    key: &[u8; 32],
    offer: &FileOfferMetadata,
    recv_task_id: &str,
    task_is_folder: bool,
    part_path: &Path,
    idx_path: &Path,
    received_set: &mut HashSet<u32>,
    initial_bytes: u64,
) -> Result<bool, String> {
    let mut speed_window_start = Instant::now();
    let mut speed_window_bytes = 0u64;
    let mut current_speed_bps = 0u64;
    let mut file_bytes_done = initial_bytes;
    let mut stream_completed = false;

    loop {
        let len_res = timeout(Duration::from_secs(30), stream.read_u32()).await;
        let frame_len = match len_res {
            Ok(Ok(len)) => len as usize,
            Ok(Err(_)) | Err(_) => break,
        };
        if frame_len == 0 {
            stream_completed = true;
            break;
        }
        if frame_len < 4 + 24 + 16 || frame_len > MAX_CHUNK_FRAME_BYTES {
            return Err("收到非法分片帧长度".into());
        }

        let mut frame = vec![0u8; frame_len];
        if timeout(Duration::from_secs(30), stream.read_exact(&mut frame))
            .await
            .map_err(|_| "读取分片数据超时".to_string())?
            .is_err()
        {
            break;
        }

        let chunk_index = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        if chunk_index >= offer.total_chunks {
            return Err("分片索引超出范围".into());
        }
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes.copy_from_slice(&frame[4..28]);
        let decrypted = decrypt_bytes(key, &nonce_bytes, &frame[28..])?;
        if decrypted.len() < 4 {
            return Err("分片认证载荷损坏".into());
        }
        let inner_index =
            u32::from_be_bytes([decrypted[0], decrypted[1], decrypted[2], decrypted[3]]);
        if inner_index != chunk_index {
            return Err("分片索引不匹配".into());
        }
        let chunk_data = decrypted[4..].to_vec();
        let expected_len = expected_chunk_len(offer.total_size, offer.chunk_size, chunk_index);
        if chunk_data.len() != expected_len {
            return Err("分片长度与预期不符".into());
        }

        let part_clone = part_path.to_path_buf();
        let idx_clone = idx_path.to_path_buf();
        let offset = chunk_index as u64 * offer.chunk_size as u64;
        let already_written = received_set.contains(&chunk_index);
        tokio::task::spawn_blocking(move || {
            let mut part = OpenOptions::new()
                .write(true)
                .open(&part_clone)
                .map_err(|e| format!("打开临时分片失败：{e}"))?;
            part.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("定位分片偏移失败：{e}"))?;
            part.write_all(&chunk_data)
                .map_err(|e| format!("写入分片失败：{e}"))?;
            if !already_written {
                let mut idx_file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&idx_clone)
                    .map_err(|e| format!("更新断点索引失败：{e}"))?;
                idx_file
                    .write_all(&chunk_index.to_le_bytes())
                    .map_err(|e| format!("写入断点索引失败：{e}"))?;
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;

        if received_set.insert(chunk_index) {
            file_bytes_done = file_bytes_done.saturating_add(expected_len as u64);
            speed_window_bytes = speed_window_bytes.saturating_add(expected_len as u64);
        }
        let elapsed = speed_window_start.elapsed();
        if elapsed >= Duration::from_millis(350) {
            current_speed_bps =
                ((speed_window_bytes as f64) / elapsed.as_secs_f64()).round() as u64;
            speed_window_start = Instant::now();
            speed_window_bytes = 0;
        }

        {
            let mut guard = state.write().await;
            if let Some(task) = guard.file_tasks.get_mut(recv_task_id) {
                if !task_is_folder {
                    task.transferred_bytes = file_bytes_done;
                } else {
                    task.transferred_bytes = task
                        .transferred_bytes
                        .saturating_add(if already_written { 0 } else { expected_len as u64 })
                        .min(task.total_bytes);
                }
                task.speed_bps = current_speed_bps;
                task.updated_at = now_millis();
            }
        }

        let mut ack_buf = [0u8; 5];
        ack_buf[0] = 1;
        ack_buf[1..5].copy_from_slice(&chunk_index.to_be_bytes());
        if stream.write_all(&ack_buf).await.is_err() {
            break;
        }
    }

    Ok(stream_completed)
}

async fn advance_recv_task_on_file_done(
    state: &SharedState,
    device_id: &str,
    receive_dir: &Path,
    offer: &FileOfferMetadata,
) {
    let recv_task_id = format!(
        "recv:{}:{}",
        device_id,
        offer.folder_id.as_deref().unwrap_or(&offer.transfer_id)
    );
    let task_is_folder = offer.folder_id.is_some();
    let mut guard = state.write().await;
    if let Some(task) = guard.file_tasks.get_mut(&recv_task_id) {
        task.completed_files += 1;
        task.updated_at = now_millis();
        if !task_is_folder || task.completed_files >= task.file_count {
            guard.remove_file_task(&recv_task_id);
        }
    }
    if let Some(folder_id) = offer.folder_id.as_deref() {
        let group_key = format!("received:{device_id}:{folder_id}");
        let history_done = guard
            .file_transfers
            .iter()
            .find(|r| r.is_folder && r.group_key.as_deref() == Some(&group_key))
            .map(|r| r.children.len())
            .unwrap_or(0);
        if history_done >= offer.folder_file_count.unwrap_or(1) {
            let root_key = (
                device_id.to_string(),
                folder_id.to_string(),
                receive_dir.to_string_lossy().into_owned(),
            );
            guard.folder_receive_roots.remove(&root_key);
        }
    }
}

async fn remove_recv_task_if_idle(state: &SharedState, recv_task_id: &str) {
    let mut guard = state.write().await;
    guard.remove_file_task(recv_task_id);
}

async fn resolve_final_destination(
    state: &SharedState,
    sender_device_id: &str,
    receive_dir: &Path,
    offer: &FileOfferMetadata,
) -> Result<PathBuf, String> {
    if let (Some(folder_id), Some(raw_rel)) = (
        offer.folder_id.as_deref(),
        offer.relative_path.as_deref(),
    ) {
        let clean_rel = sanitize_relative_path(raw_rel)?;
        let root_name = {
            let mut guard = state.write().await;
            let key = (
                sender_device_id.to_string(),
                folder_id.to_string(),
                receive_dir.to_string_lossy().into_owned(),
            );
            if let Some(existing) = guard.folder_receive_roots.get(&key) {
                existing.clone()
            } else {
                let assigned = unique_folder_root(
                    receive_dir,
                    offer.folder_name.as_deref().unwrap_or("folder"),
                );
                guard.folder_receive_roots.insert(key, assigned.clone());
                assigned
            }
        };
        Ok(unique_dest_path(&receive_dir.join(root_name).join(clean_rel)))
    } else {
        let clean_name = sanitize_single_name(&offer.file_name, "file");
        Ok(unique_dest_path(&receive_dir.join(clean_name)))
    }
}

async fn record_received_history(
    state: &SharedState,
    sender_device_id: &str,
    peer_name: &str,
    offer: &FileOfferMetadata,
) {
    let now = now_millis();
    let mut guard = state.write().await;
    if let Some(folder_id) = offer.folder_id.as_deref() {
        let group_key = format!("received:{sender_device_id}:{folder_id}");
        let folder_name = sanitize_single_name(
            offer.folder_name.as_deref().unwrap_or("文件夹"),
            "文件夹",
        );
        let child_name = offer
            .relative_path
            .clone()
            .unwrap_or_else(|| sanitize_single_name(&offer.file_name, "file"));
        guard.record_folder_file_result(
            &group_key,
            &folder_name,
            "received",
            peer_name,
            FileTransferChild {
                id: offer.transfer_id.clone(),
                name: child_name,
                byte_size: offer.total_size,
                created_at: now,
                success: true,
            },
        );
    } else {
        guard.add_file_transfer(FileTransferRecord {
            id: uuid::Uuid::new_v4().to_string(),
            group_key: None,
            name: sanitize_single_name(&offer.file_name, "file"),
            direction: "received".into(),
            peer_name: peer_name.to_string(),
            byte_size: offer.total_size,
            created_at: now,
            success: true,
            is_folder: false,
            children: Vec::new(),
        });
    }
}

pub async fn handle_file_cancel(
    mut stream: TcpStream,
    state: SharedState,
    device_id: String,
    nonce: String,
    ciphertext: String,
) -> Result<(), String> {
    let (key, receive_dir) = {
        let state = state.read().await;
        let Some(peer) = state.config.peers.get(&device_id) else {
            let _ = write_frame(
                &mut stream,
                &WireMessage::Error {
                    reason: "设备未受信任".into(),
                },
            )
            .await;
            return Ok(());
        };
        (decode_key(&peer.shared_key)?, state.resolved_file_receive_dir())
    };

    let plaintext = decrypt(&key, &nonce, &ciphertext)?;
    let cancel: FileCancelPayload =
        serde_json::from_slice(&plaintext).map_err(|e| format!("解析取消请求失败：{e}"))?;

    let rel_key = match cancel.relative_path.as_deref() {
        Some(raw) => sanitize_relative_path(raw)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| sanitize_single_name(&cancel.file_name, "file")),
        None => sanitize_single_name(&cancel.file_name, "file"),
    };
    let key_hash = temp_key(&device_id, &cancel.fingerprint, &rel_key);
    let (part_path, meta_path, idx_path) = temp_paths(&receive_dir, &key_hash);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = fs::remove_file(part_path);
        let _ = fs::remove_file(meta_path);
        let _ = fs::remove_file(idx_path);
    })
    .await;

    if let Some(folder_id) = cancel.folder_id {
        let recv_task_id = format!("recv:{device_id}:{folder_id}");
        let root_key = (
            device_id.clone(),
            folder_id,
            receive_dir.to_string_lossy().into_owned(),
        );
        let mut guard = state.write().await;
        guard.remove_file_task(&recv_task_id);
        guard.folder_receive_roots.remove(&root_key);
    }

    write_frame(&mut stream, &WireMessage::Ack)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn write_encrypted_offer_ack(
    stream: &mut TcpStream,
    key: &[u8; 32],
    ack: FileOfferAck,
) -> Result<(), String> {
    let payload = serde_json::to_vec(&ack).map_err(|e| e.to_string())?;
    let (nonce, ciphertext) = encrypt(key, &payload)?;
    write_frame(stream, &WireMessage::FileOfferAck { nonce, ciphertext })
        .await
        .map_err(|e| e.to_string())
}

pub async fn start_send_batches(state: SharedState, paths: Vec<PathBuf>) -> Result<(), String> {
    let path_count = paths.len();
    if path_count == 0 {
        return Err("请选择至少一个文件或文件夹".into());
    }
    let batches = tokio::task::spawn_blocking(move || collect_transfer_batches(&paths))
        .await
        .map_err(|e| format!("读取待发送文件失败：{e}"))??;

    let (enabled_count, target_peers) = {
        let guard = state.read().await;
        let now = now_millis();
        let mut enabled_total = 0usize;
        let mut online_targets = Vec::new();
        for peer in guard.config.peers.values() {
            if !peer.file_transfer_enabled {
                continue;
            }
            enabled_total += 1;
            let discovered = guard.discovered.get(&peer.device_id);
            let is_online = discovered
                .is_some_and(|d| now.saturating_sub(d.last_seen) < crate::model::ONLINE_TTL_MILLIS)
                || peer
                    .last_seen
                    .is_some_and(|seen| now.saturating_sub(seen) < crate::model::ONLINE_TTL_MILLIS);
            if is_online && resolve_peer_endpoint(peer, discovered).is_some() {
                online_targets.push((peer.device_id.clone(), peer.device_name.clone()));
            }
        }
        (enabled_total, online_targets)
    };

    if enabled_count == 0 {
        return Err("请先在下方设备列表中开启至少一台接收设备的开关".into());
    }
    if target_peers.is_empty() {
        return Err("已开启文件传输开关的设备当前均不在线".into());
    }

    let mut spawned_task_ids = Vec::new();
    {
        let mut guard = state.write().await;
        for (peer_id, peer_name) in &target_peers {
            for batch in &batches {
                let task_id = uuid::Uuid::new_v4().to_string();
                let paused = Arc::new(AtomicBool::new(false));
                let cancelled = Arc::new(AtomicBool::new(false));
                guard.upsert_file_task(FileTransferTaskView {
                    task_id: task_id.clone(),
                    group_id: batch.folder_id.clone(),
                    name: batch.name.clone(),
                    direction: "sent".into(),
                    peer_id: peer_id.clone(),
                    peer_name: peer_name.clone(),
                    total_bytes: batch.total_bytes,
                    transferred_bytes: 0,
                    speed_bps: 0,
                    status: FileTaskStatus::Transferring,
                    is_folder: batch.is_folder,
                    file_count: batch.files.len(),
                    completed_files: 0,
                    error: None,
                    updated_at: now_millis(),
                });
                guard.file_handles.insert(
                    task_id.clone(),
                    FileTaskHandle {
                        paused,
                        cancelled,
                        worker_running: Arc::new(AtomicBool::new(true)),
                        peer_id: peer_id.clone(),
                        batch: batch.clone(),
                        completed_files: HashSet::new(),
                    },
                );
                spawned_task_ids.push(task_id);
            }
        }
    }

    for task_id in spawned_task_ids {
        let state_clone = state.clone();
        tauri::async_runtime::spawn(async move {
            run_outgoing_task(state_clone, task_id).await;
        });
    }
    Ok(())
}

pub async fn pause_task(state: SharedState, task_id: &str) -> Result<(), String> {
    let mut guard = state.write().await;
    let handle = guard
        .file_handles
        .get(task_id)
        .ok_or_else(|| "未找到对应的传输任务".to_string())?
        .clone();
    handle.paused.store(true, Ordering::SeqCst);
    if let Some(task) = guard.file_tasks.get_mut(task_id) {
        task.status = FileTaskStatus::Paused;
        task.speed_bps = 0;
        task.updated_at = now_millis();
    }
    Ok(())
}

pub async fn resume_task(state: SharedState, task_id: &str) -> Result<(), String> {
    let should_spawn = {
        let mut guard = state.write().await;
        let handle = guard
            .file_handles
            .get(task_id)
            .ok_or_else(|| "未找到可续传的任务".to_string())?
            .clone();
        handle.paused.store(false, Ordering::SeqCst);
        handle.cancelled.store(false, Ordering::SeqCst);
        if let Some(task) = guard.file_tasks.get_mut(task_id) {
            if task.status != FileTaskStatus::Transferring {
                task.status = FileTaskStatus::Transferring;
                task.error = None;
                task.updated_at = now_millis();
            }
        }
        handle
            .worker_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    };
    if should_spawn {
        let state_clone = state.clone();
        let task_id_owned = task_id.to_string();
        tauri::async_runtime::spawn(async move {
            run_outgoing_task(state_clone, task_id_owned).await;
        });
    }
    Ok(())
}

pub async fn cancel_task(state: SharedState, task_id: &str) -> Result<(), String> {
    let (handle, endpoint_info, local_id) = {
        let mut guard = state.write().await;
        let handle = guard.file_handles.remove(task_id);
        guard.remove_file_task(task_id);
        let info = handle.as_ref().and_then(|h| {
            let peer = guard.config.peers.get(&h.peer_id)?;
            let (addr, port) = resolve_peer_endpoint(peer, guard.discovered.get(&h.peer_id))?;
            Some((peer.shared_key.clone(), addr, port))
        });
        (handle, info, guard.config.device_id.clone())
    };

    if let Some(handle) = handle {
        handle.cancelled.store(true, Ordering::SeqCst);
        if let Some((shared_key, addr, port)) = endpoint_info {
            if let Ok(key) = decode_key(&shared_key) {
                tauri::async_runtime::spawn(async move {
                    for (index, file) in handle.batch.files.iter().enumerate() {
                        if handle.completed_files.contains(&index) {
                            continue;
                        }
                        if send_cancel_notice(
                            &local_id,
                            &key,
                            &addr,
                            port,
                            FileCancelPayload {
                                fingerprint: file.fingerprint.clone(),
                                file_name: file.file_name.clone(),
                                relative_path: file.relative_path.clone(),
                                folder_id: handle.batch.folder_id.clone(),
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

async fn send_cancel_notice(
    local_device_id: &str,
    key: &[u8; 32],
    address: &str,
    port: u16,
    cancel: FileCancelPayload,
) -> Result<(), String> {
    let payload = serde_json::to_vec(&cancel).map_err(|e| e.to_string())?;
    let (nonce, ciphertext) = encrypt(key, &payload)?;
    let mut stream = timeout(
        Duration::from_secs(2),
        TcpStream::connect(format!("{address}:{port}")),
    )
    .await
    .map_err(|_| "连接超时".to_string())?
    .map_err(|e| e.to_string())?;
    write_frame(
        &mut stream,
        &WireMessage::FileCancel {
            device_id: local_device_id.to_string(),
            nonce,
            ciphertext,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let _ = timeout(Duration::from_secs(2), read_frame(&mut stream)).await;
    Ok(())
}

pub async fn run_outgoing_task(state: SharedState, task_id: String) {
    loop {
        let (local_device_id, handle) = {
            let guard = state.read().await;
            let Some(handle) = guard.file_handles.get(&task_id).cloned() else {
                return;
            };
            (guard.config.device_id.clone(), handle)
        };

        let mut stopped_early = false;
        let batch = handle.batch.clone();
        let total_files = batch.files.len();

        for (file_idx, file_spec) in batch.files.iter().enumerate() {
            if handle.cancelled.load(Ordering::SeqCst) {
                stopped_early = true;
                break;
            }
            if handle.paused.load(Ordering::SeqCst) {
                set_task_paused(&state, &task_id).await;
                stopped_early = true;
                break;
            }
            let already_completed = {
                let guard = state.read().await;
                guard
                    .file_handles
                    .get(&task_id)
                    .is_some_and(|h| h.completed_files.contains(&file_idx))
            };
            if already_completed {
                continue;
            }

            let (peer_name, key, address, port) = {
                let guard = state.read().await;
                let Some(peer) = guard.config.peers.get(&handle.peer_id) else {
                    set_task_failed(&state, &task_id, "接收设备已解除绑定").await;
                    stopped_early = true;
                    break;
                };
                let Some((address, port)) =
                    resolve_peer_endpoint(peer, guard.discovered.get(&handle.peer_id))
                else {
                    set_task_failed(&state, &task_id, "找不到接收设备地址").await;
                    stopped_early = true;
                    break;
                };
                let Ok(key) = decode_key(&peer.shared_key) else {
                    set_task_failed(&state, &task_id, "设备密钥无效").await;
                    stopped_early = true;
                    break;
                };
                (peer.device_name.clone(), key, address, port)
            };

            let completed_prefix_bytes: u64 = {
                let guard = state.read().await;
                let done_set = guard
                    .file_handles
                    .get(&task_id)
                    .map(|h| &h.completed_files);
                batch
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| done_set.is_some_and(|s| s.contains(idx)))
                    .map(|(_, f)| f.total_size)
                    .sum()
            };

            let outcome = send_single_file_session(
                &state,
                &task_id,
                &local_device_id,
                &key,
                &address,
                port,
                &batch,
                file_spec,
                completed_prefix_bytes,
                &handle.paused,
                &handle.cancelled,
            )
            .await;

            match outcome {
                Ok(TransferOutcome::Completed) => {
                    let mut guard = state.write().await;
                    if let Some(h) = guard.file_handles.get_mut(&task_id) {
                        h.completed_files.insert(file_idx);
                    }
                    let done_count = guard
                        .file_handles
                        .get(&task_id)
                        .map(|h| h.completed_files.len())
                        .unwrap_or(file_idx + 1);
                    if let Some(task) = guard.file_tasks.get_mut(&task_id) {
                        task.completed_files = done_count;
                        task.transferred_bytes =
                            completed_prefix_bytes.saturating_add(file_spec.total_size);
                        task.updated_at = now_millis();
                    }

                    if batch.is_folder {
                        let group_key = format!(
                            "sent:{}:{}",
                            handle.peer_id,
                            batch.folder_id.as_deref().unwrap_or(&batch.batch_id)
                        );
                        let child_name = file_spec
                            .relative_path
                            .clone()
                            .unwrap_or_else(|| file_spec.file_name.clone());
                        guard.record_folder_file_result(
                            &group_key,
                            &batch.name,
                            "sent",
                            &peer_name,
                            FileTransferChild {
                                id: format!("{task_id}:{file_idx}"),
                                name: child_name,
                                byte_size: file_spec.total_size,
                                created_at: now_millis(),
                                success: true,
                            },
                        );
                    } else {
                        guard.add_file_transfer(FileTransferRecord {
                            id: uuid::Uuid::new_v4().to_string(),
                            group_key: None,
                            name: file_spec.file_name.clone(),
                            direction: "sent".into(),
                            peer_name,
                            byte_size: file_spec.total_size,
                            created_at: now_millis(),
                            success: true,
                            is_folder: false,
                            children: Vec::new(),
                        });
                    }

                    if done_count >= total_files {
                        guard.file_handles.remove(&task_id);
                        guard.remove_file_task(&task_id);
                    }
                }
                Ok(TransferOutcome::Paused) => {
                    set_task_paused(&state, &task_id).await;
                    stopped_early = true;
                    break;
                }
                Ok(TransferOutcome::Cancelled) => {
                    let mut guard = state.write().await;
                    guard.file_handles.remove(&task_id);
                    guard.remove_file_task(&task_id);
                    stopped_early = true;
                    break;
                }
                Err(err) => {
                    set_task_failed(&state, &task_id, &err).await;
                    stopped_early = true;
                    break;
                }
            }
        }

        handle.worker_running.store(false, Ordering::SeqCst);

        // If user clicked resume while this worker was still winding down from a pause,
        // re-acquire worker_running atomically and continue without spawning duplicates.
        if stopped_early && !handle.paused.load(Ordering::SeqCst) && !handle.cancelled.load(Ordering::SeqCst)
        {
            let should_continue = {
                let guard = state.read().await;
                guard
                    .file_tasks
                    .get(&task_id)
                    .is_some_and(|t| t.status == FileTaskStatus::Transferring)
                    && guard.file_handles.contains_key(&task_id)
            };
            if should_continue
                && handle
                    .worker_running
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                continue;
            }
        }
        break;
    }
}

async fn set_task_paused(state: &SharedState, task_id: &str) {
    let mut guard = state.write().await;
    if let Some(task) = guard.file_tasks.get_mut(task_id) {
        task.status = FileTaskStatus::Paused;
        task.speed_bps = 0;
        task.updated_at = now_millis();
    }
}

async fn set_task_failed(state: &SharedState, task_id: &str, reason: &str) {
    let mut guard = state.write().await;
    if let Some(task) = guard.file_tasks.get_mut(task_id) {
        task.status = FileTaskStatus::Failed;
        task.speed_bps = 0;
        task.error = Some(reason.to_string());
        task.updated_at = now_millis();
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_file_session(
    state: &SharedState,
    task_id: &str,
    local_device_id: &str,
    key: &[u8; 32],
    address: &str,
    port: u16,
    batch: &OutgoingBatch,
    file_spec: &OutgoingFileSpec,
    completed_prefix_bytes: u64,
    paused: &Arc<AtomicBool>,
    cancelled: &Arc<AtomicBool>,
) -> Result<TransferOutcome, String> {
    let total_chunks = if file_spec.total_size == 0 {
        0u32
    } else {
        file_spec
            .total_size
            .div_ceil(FILE_CHUNK_SIZE as u64)
            .try_into()
            .map_err(|_| "文件分片数量超出协议限制".to_string())?
    };

    let offer = FileOfferMetadata {
        transfer_id: uuid::Uuid::new_v4().to_string(),
        fingerprint: file_spec.fingerprint.clone(),
        file_name: file_spec.file_name.clone(),
        relative_path: file_spec.relative_path.clone(),
        folder_id: batch.folder_id.clone(),
        folder_name: batch.is_folder.then(|| batch.name.clone()),
        folder_file_count: batch.is_folder.then_some(batch.files.len()),
        folder_total_bytes: batch.is_folder.then_some(batch.total_bytes),
        total_size: file_spec.total_size,
        chunk_size: FILE_CHUNK_SIZE as u32,
        total_chunks,
    };

    let offer_json = serde_json::to_vec(&offer).map_err(|e| e.to_string())?;
    let (nonce, ciphertext) = encrypt(key, &offer_json)?;

    let mut stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(format!("{address}:{port}")),
    )
    .await
    .map_err(|_| "连接接收设备超时".to_string())?
    .map_err(|e| format!("连接接收设备失败：{e}"))?;

    write_frame(
        &mut stream,
        &WireMessage::FileOffer {
            device_id: local_device_id.to_string(),
            nonce,
            ciphertext,
        },
    )
    .await
    .map_err(|e| format!("发送文件请求失败：{e}"))?;

    let ack_msg = timeout(Duration::from_secs(10), read_frame(&mut stream))
        .await
        .map_err(|_| "等待接收端确认超时".to_string())?
        .map_err(|e| format!("读取接收端响应失败：{e}"))?;

    let ack = match ack_msg {
        WireMessage::FileOfferAck { nonce, ciphertext } => {
            let plain = decrypt(key, &nonce, &ciphertext)?;
            serde_json::from_slice::<FileOfferAck>(&plain)
                .map_err(|e| format!("解析接收确认失败：{e}"))?
        }
        WireMessage::Error { reason } => return Err(reason),
        _ => return Err("接收端返回了无效响应".into()),
    };

    if !ack.accept {
        return Err(ack.reason.unwrap_or_else(|| "接收端拒绝接收文件".into()));
    }

    if ack.completed || file_spec.total_size == 0 {
        match timeout(Duration::from_secs(10), read_frame(&mut stream))
            .await
            .map_err(|_| "等待完成确认超时".to_string())?
            .map_err(|e| format!("读取完成确认失败：{e}"))?
        {
            WireMessage::Ack => return Ok(TransferOutcome::Completed),
            WireMessage::Error { reason } => return Err(reason),
            _ => return Err("接收端返回了无效完成响应".into()),
        }
    }

    let received_set: HashSet<u32> = ack.received_chunks.into_iter().collect();
    let mut file_sent_bytes: u64 = received_set
        .iter()
        .filter(|&&idx| idx < total_chunks)
        .map(|&idx| expected_chunk_len(file_spec.total_size, FILE_CHUNK_SIZE as u32, idx) as u64)
        .sum();

    {
        let mut guard = state.write().await;
        if let Some(task) = guard.file_tasks.get_mut(task_id) {
            task.transferred_bytes = completed_prefix_bytes.saturating_add(file_sent_bytes);
            task.updated_at = now_millis();
        }
    }

    let mut speed_window_start = Instant::now();
    let mut speed_window_bytes = 0u64;
    let mut current_speed_bps = 0u64;

    for chunk_index in 0..total_chunks {
        if received_set.contains(&chunk_index) {
            continue;
        }
        if cancelled.load(Ordering::SeqCst) {
            return Ok(TransferOutcome::Cancelled);
        }
        if paused.load(Ordering::SeqCst) {
            return Ok(TransferOutcome::Paused);
        }

        let source_path = file_spec.source_path.clone();
        let expected_len =
            expected_chunk_len(file_spec.total_size, FILE_CHUNK_SIZE as u32, chunk_index);
        let offset = chunk_index as u64 * FILE_CHUNK_SIZE as u64;
        let chunk_bytes = tokio::task::spawn_blocking(move || {
            let mut file =
                File::open(&source_path).map_err(|e| format!("读取源文件失败：{e}"))?;
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("定位源文件分片失败：{e}"))?;
            let mut buf = vec![0u8; expected_len];
            file.read_exact(&mut buf)
                .map_err(|e| format!("读取源文件分片失败：{e}"))?;
            Ok::<Vec<u8>, String>(buf)
        })
        .await
        .map_err(|e| e.to_string())??;

        let mut plain = Vec::with_capacity(4 + chunk_bytes.len());
        plain.extend_from_slice(&chunk_index.to_be_bytes());
        plain.extend_from_slice(&chunk_bytes);
        let (nonce_bytes, encrypted) = encrypt_bytes(key, &plain)?;

        let frame_len = 4 + 24 + encrypted.len();
        let mut frame = Vec::with_capacity(4 + frame_len);
        frame.extend_from_slice(&(frame_len as u32).to_be_bytes());
        frame.extend_from_slice(&chunk_index.to_be_bytes());
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&encrypted);

        timeout(Duration::from_secs(30), stream.write_all(&frame))
            .await
            .map_err(|_| "发送文件分片超时".to_string())?
            .map_err(|e| format!("发送文件分片失败：{e}"))?;

        let mut ack_buf = [0u8; 5];
        timeout(Duration::from_secs(30), stream.read_exact(&mut ack_buf))
            .await
            .map_err(|_| "等待分片确认超时".to_string())?
            .map_err(|e| format!("读取分片确认失败：{e}"))?;

        let ack_idx = u32::from_be_bytes([ack_buf[1], ack_buf[2], ack_buf[3], ack_buf[4]]);
        if ack_buf[0] != 1 || ack_idx != chunk_index {
            return Err("分片确认校验失败".into());
        }

        file_sent_bytes = file_sent_bytes.saturating_add(expected_len as u64);
        speed_window_bytes = speed_window_bytes.saturating_add(expected_len as u64);
        let elapsed = speed_window_start.elapsed();
        if elapsed >= Duration::from_millis(350) {
            current_speed_bps =
                ((speed_window_bytes as f64) / elapsed.as_secs_f64()).round() as u64;
            speed_window_start = Instant::now();
            speed_window_bytes = 0;
        }

        {
            let mut guard = state.write().await;
            if let Some(task) = guard.file_tasks.get_mut(task_id) {
                task.transferred_bytes = completed_prefix_bytes.saturating_add(file_sent_bytes);
                task.speed_bps = current_speed_bps;
                task.updated_at = now_millis();
            }
        }
    }

    // Send end-of-file sentinel.
    stream
        .write_all(&0u32.to_be_bytes())
        .await
        .map_err(|e| format!("发送结束标记失败：{e}"))?;

    match timeout(Duration::from_secs(30), read_frame(&mut stream))
        .await
        .map_err(|_| "等待文件落盘确认超时".to_string())?
        .map_err(|e| format!("读取落盘确认失败：{e}"))?
    {
        WireMessage::Ack => Ok(TransferOutcome::Completed),
        WireMessage::Error { reason } => Err(reason),
        _ => Err("接收端返回了无效落盘确认".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{encode_key, random_key},
        model::TrustedPeer,
        state::AppState,
    };
    use tokio::net::TcpListener;
    use tokio::sync::RwLock;

    #[test]
    fn sanitize_relative_path_blocks_traversal_and_absolute_paths() {
        assert!(sanitize_relative_path("../secret.txt").is_err());
        assert!(sanitize_relative_path("a/../../secret.txt").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path(r"C:\Windows\win.ini").is_err());
        assert!(sanitize_relative_path("").is_err());
        assert_eq!(
            sanitize_relative_path("docs/2026/report.pdf").unwrap(),
            PathBuf::from("docs").join("2026").join("report.pdf")
        );
    }

    #[test]
    fn unique_dest_path_increments_suffix_when_colliding() {
        let dir = std::env::temp_dir().join(format!("lanclip-unique-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let base = dir.join("report.pdf");
        assert_eq!(unique_dest_path(&base), base);

        fs::write(&base, b"1").unwrap();
        let first = unique_dest_path(&base);
        assert_eq!(first, dir.join("report (1).pdf"));

        fs::write(&first, b"2").unwrap();
        let second = unique_dest_path(&base);
        assert_eq!(second, dir.join("report (2).pdf"));

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn chunked_transfer_resumes_from_partial_chunks_over_tcp() {
        let root = std::env::temp_dir().join(format!("lanclip-xfer-test-{}", uuid::Uuid::new_v4()));
        let sender_dir = root.join("sender");
        let receiver_dir = root.join("receiver");
        fs::create_dir_all(&sender_dir).unwrap();
        fs::create_dir_all(&receiver_dir).unwrap();

        let source_file = sender_dir.join("big-sample.bin");
        let file_bytes: Vec<u8> = (0..(FILE_CHUNK_SIZE * 2 + 123_456))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        fs::write(&source_file, &file_bytes).unwrap();

        let shared_key = encode_key(&random_key());
        let key_bytes = decode_key(&shared_key).unwrap();

        let mut sender_state =
            AppState::load_with_download_dir(root.join("sender.json"), sender_dir.clone()).unwrap();
        let mut receiver_state =
            AppState::load_with_download_dir(root.join("receiver.json"), receiver_dir.clone())
                .unwrap();

        let sender_id = sender_state.config.device_id.clone();
        let receiver_id = receiver_state.config.device_id.clone();

        sender_state.config.peers.insert(
            receiver_id.clone(),
            TrustedPeer {
                device_id: receiver_id.clone(),
                device_name: "Receiver".into(),
                shared_key: shared_key.clone(),
                paired_at: 1,
                last_seen: Some(now_millis()),
                last_address: Some("127.0.0.1".into()),
                last_port: None,
                file_transfer_enabled: true,
            },
        );
        receiver_state.config.peers.insert(
            sender_id.clone(),
            TrustedPeer {
                device_id: sender_id.clone(),
                device_name: "Sender".into(),
                shared_key: shared_key.clone(),
                paired_at: 1,
                last_seen: Some(now_millis()),
                last_address: Some("127.0.0.1".into()),
                last_port: None,
                file_transfer_enabled: true,
            },
        );

        let sender_shared: SharedState = Arc::new(RwLock::new(sender_state));
        let receiver_shared: SharedState = Arc::new(RwLock::new(receiver_state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let recv_loop_state = receiver_shared.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, peer_addr) = listener.accept().await.unwrap();
                let msg = read_frame(&mut stream).await.unwrap();
                let WireMessage::FileOffer {
                    device_id,
                    nonce,
                    ciphertext,
                } = msg
                else {
                    panic!("expected FileOffer");
                };
                let _ = handle_file_offer(
                    stream,
                    peer_addr,
                    recv_loop_state.clone(),
                    device_id,
                    nonce,
                    ciphertext,
                )
                .await;
            }
        });

        let batches = collect_transfer_batches(&[source_file.clone()]).unwrap();
        let batch = batches[0].clone();
        let file_spec = batch.files[0].clone();

        // First session: send Offer and chunk 0 manually, then drop stream to simulate mid-transfer disconnect.
        {
            let offer = FileOfferMetadata {
                transfer_id: "t-partial".into(),
                fingerprint: file_spec.fingerprint.clone(),
                file_name: file_spec.file_name.clone(),
                relative_path: None,
                folder_id: None,
                folder_name: None,
                folder_file_count: None,
                folder_total_bytes: None,
                total_size: file_spec.total_size,
                chunk_size: FILE_CHUNK_SIZE as u32,
                total_chunks: 3,
            };
            let (nonce, ciphertext) =
                encrypt(&key_bytes, &serde_json::to_vec(&offer).unwrap()).unwrap();
            let mut stream = TcpStream::connect(addr).await.unwrap();
            write_frame(
                &mut stream,
                &WireMessage::FileOffer {
                    device_id: sender_id.clone(),
                    nonce,
                    ciphertext,
                },
            )
            .await
            .unwrap();
            let ack = read_frame(&mut stream).await.unwrap();
            assert!(matches!(ack, WireMessage::FileOfferAck { .. }));

            let mut plain = Vec::with_capacity(4 + FILE_CHUNK_SIZE);
            plain.extend_from_slice(&0u32.to_be_bytes());
            plain.extend_from_slice(&file_bytes[..FILE_CHUNK_SIZE]);
            let (cnonce, ctext) = encrypt_bytes(&key_bytes, &plain).unwrap();
            let flen = 4 + 24 + ctext.len();
            let mut frame = Vec::with_capacity(4 + flen);
            frame.extend_from_slice(&(flen as u32).to_be_bytes());
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame.extend_from_slice(&cnonce);
            frame.extend_from_slice(&ctext);
            stream.write_all(&frame).await.unwrap();
            let mut ack_buf = [0u8; 5];
            stream.read_exact(&mut ack_buf).await.unwrap();
            assert_eq!(ack_buf[0], 1);
            drop(stream);
        }

        // Wait briefly for receiver to clean up transient recv task while keeping .part on disk.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let tmp_entries: Vec<_> = fs::read_dir(receiver_dir.join(FILE_TMP_DIR_NAME))
            .unwrap()
            .collect();
        assert_eq!(tmp_entries.len(), 3); // .part, .meta.json, .idx

        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let task_id = "test-task".to_string();
        {
            let mut guard = sender_shared.write().await;
            guard.upsert_file_task(FileTransferTaskView {
                task_id: task_id.clone(),
                group_id: None,
                name: batch.name.clone(),
                direction: "sent".into(),
                peer_id: receiver_id.clone(),
                peer_name: "Receiver".into(),
                total_bytes: batch.total_bytes,
                transferred_bytes: 0,
                speed_bps: 0,
                status: FileTaskStatus::Transferring,
                is_folder: false,
                file_count: 1,
                completed_files: 0,
                error: None,
                updated_at: now_millis(),
            });
        }

        let second_outcome = send_single_file_session(
            &sender_shared,
            &task_id,
            &sender_id,
            &key_bytes,
            "127.0.0.1",
            addr.port(),
            &batch,
            &file_spec,
            0,
            &paused,
            &cancelled,
        )
        .await
        .unwrap();
        assert_eq!(second_outcome, TransferOutcome::Completed);

        server_task.await.unwrap();
        let received_file = receiver_dir.join("big-sample.bin");
        assert!(received_file.exists());
        assert_eq!(fs::read(&received_file).unwrap(), file_bytes);

        let remaining_tmp: Vec<_> = fs::read_dir(receiver_dir.join(FILE_TMP_DIR_NAME))
            .unwrap()
            .collect();
        assert!(remaining_tmp.is_empty());

        let recv_guard = receiver_shared.read().await;
        assert_eq!(recv_guard.file_transfers.len(), 1);
        assert_eq!(recv_guard.file_transfers[0].name, "big-sample.bin");
        assert_eq!(recv_guard.file_transfers[0].byte_size, file_bytes.len() as u64);

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn file_cancel_removes_partial_temp_files() {
        let root = std::env::temp_dir().join(format!("lanclip-cancel-test-{}", uuid::Uuid::new_v4()));
        let receiver_dir = root.join("receiver");
        fs::create_dir_all(receiver_dir.join(FILE_TMP_DIR_NAME)).unwrap();

        let shared_key = encode_key(&random_key());
        let key_bytes = decode_key(&shared_key).unwrap();
        let mut receiver_state =
            AppState::load_with_download_dir(root.join("receiver.json"), receiver_dir.clone())
                .unwrap();
        let sender_id = "sender-1".to_string();
        receiver_state.config.peers.insert(
            sender_id.clone(),
            TrustedPeer {
                device_id: sender_id.clone(),
                device_name: "Sender".into(),
                shared_key,
                paired_at: 1,
                last_seen: Some(now_millis()),
                last_address: Some("127.0.0.1".into()),
                last_port: None,
                file_transfer_enabled: true,
            },
        );
        let receiver_shared: SharedState = Arc::new(RwLock::new(receiver_state));

        let key_hash = temp_key(&sender_id, "fp-123", "movie.mp4");
        let (part, meta, idx) = temp_paths(&receiver_dir, &key_hash);
        fs::write(&part, b"partial").unwrap();
        fs::write(&meta, b"{}").unwrap();
        fs::write(&idx, b"\x00\x00\x00\x00").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recv_state = receiver_shared.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let WireMessage::FileCancel {
                device_id,
                nonce,
                ciphertext,
            } = read_frame(&mut stream).await.unwrap()
            else {
                panic!("expected FileCancel");
            };
            handle_file_cancel(stream, recv_state, device_id, nonce, ciphertext)
                .await
                .unwrap();
        });

        send_cancel_notice(
            &sender_id,
            &key_bytes,
            "127.0.0.1",
            addr.port(),
            FileCancelPayload {
                fingerprint: "fp-123".into(),
                file_name: "movie.mp4".into(),
                relative_path: None,
                folder_id: None,
            },
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert!(!part.exists());
        assert!(!meta.exists());
        assert!(!idx.exists());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn collect_transfer_batches_walks_nested_folders_deterministically() {
        let root = std::env::temp_dir().join(format!("lanclip-folder-test-{}", uuid::Uuid::new_v4()));
        let folder = root.join("Project");
        fs::create_dir_all(folder.join("nested")).unwrap();
        fs::write(folder.join("a.txt"), b"alpha").unwrap();
        fs::write(folder.join("nested").join("b.txt"), b"beta").unwrap();

        let batches = collect_transfer_batches(&[folder]).unwrap();
        assert_eq!(batches.len(), 1);
        assert!(batches[0].is_folder);
        assert_eq!(batches[0].name, "Project");
        assert_eq!(batches[0].total_bytes, 9);
        assert_eq!(batches[0].files.len(), 2);
        assert_eq!(batches[0].files[0].relative_path.as_deref(), Some("a.txt"));
        assert_eq!(
            batches[0].files[1].relative_path.as_deref(),
            Some("nested/b.txt")
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn folder_with_empty_file_and_resume_clears_receiver_task_when_done() {
        let root = std::env::temp_dir().join(format!(
            "lanclip-folder-empty-test-{}",
            uuid::Uuid::new_v4()
        ));
        let sender_dir = root.join("sender");
        let receiver_dir = root.join("receiver");
        let folder = sender_dir.join("Bundle");
        fs::create_dir_all(&folder).unwrap();
        fs::create_dir_all(&receiver_dir).unwrap();

        fs::write(folder.join("01-data.bin"), vec![7u8; 16_384]).unwrap();
        fs::write(folder.join("02-empty.txt"), b"").unwrap();

        let shared_key = encode_key(&random_key());
        let key_bytes = decode_key(&shared_key).unwrap();
        let mut sender_state =
            AppState::load_with_download_dir(root.join("s.json"), sender_dir.clone()).unwrap();
        let mut receiver_state =
            AppState::load_with_download_dir(root.join("r.json"), receiver_dir.clone()).unwrap();

        let sender_id = sender_state.config.device_id.clone();
        let receiver_id = receiver_state.config.device_id.clone();

        sender_state.config.peers.insert(
            receiver_id.clone(),
            TrustedPeer {
                device_id: receiver_id.clone(),
                device_name: "Receiver".into(),
                shared_key: shared_key.clone(),
                paired_at: 1,
                last_seen: Some(now_millis()),
                last_address: Some("127.0.0.1".into()),
                last_port: None,
                file_transfer_enabled: true,
            },
        );
        receiver_state.config.peers.insert(
            sender_id.clone(),
            TrustedPeer {
                device_id: sender_id.clone(),
                device_name: "Sender".into(),
                shared_key,
                paired_at: 1,
                last_seen: Some(now_millis()),
                last_address: Some("127.0.0.1".into()),
                last_port: None,
                file_transfer_enabled: true,
            },
        );

        let sender_shared: SharedState = Arc::new(RwLock::new(sender_state));
        let receiver_shared: SharedState = Arc::new(RwLock::new(receiver_state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recv_loop = receiver_shared.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, peer_addr) = listener.accept().await.unwrap();
                let WireMessage::FileOffer {
                    device_id,
                    nonce,
                    ciphertext,
                } = read_frame(&mut stream).await.unwrap()
                else {
                    panic!("expected FileOffer");
                };
                handle_file_offer(
                    stream,
                    peer_addr,
                    recv_loop.clone(),
                    device_id,
                    nonce,
                    ciphertext,
                )
                .await
                .unwrap();
            }
        });

        let batches = collect_transfer_batches(&[folder]).unwrap();
        let batch = batches[0].clone();
        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));

        for file_spec in &batch.files {
            let outcome = send_single_file_session(
                &sender_shared,
                "folder-task",
                &sender_id,
                &key_bytes,
                "127.0.0.1",
                addr.port(),
                &batch,
                file_spec,
                0,
                &paused,
                &cancelled,
            )
            .await
            .unwrap();
            assert_eq!(outcome, TransferOutcome::Completed);
        }
        server.await.unwrap();

        let recv_guard = receiver_shared.read().await;
        assert!(recv_guard.file_tasks.is_empty());
        assert!(recv_guard.folder_receive_roots.is_empty());
        assert_eq!(recv_guard.file_transfers.len(), 1);
        assert!(recv_guard.file_transfers[0].is_folder);
        assert_eq!(recv_guard.file_transfers[0].children.len(), 2);
        assert!(receiver_dir.join("Bundle").join("01-data.bin").exists());
        assert!(receiver_dir.join("Bundle").join("02-empty.txt").exists());

        let _ = fs::remove_dir_all(root);
    }
}
