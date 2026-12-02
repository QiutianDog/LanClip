mod clipboard;
mod crypto;
mod file_transfer;
mod mirror;
mod model;
mod network;
mod secrets;
mod state;
mod system;

use clipboard::SystemClipboard;
use model::{
    AppSnapshot, MirrorDeviceView, PairingSession, SystemStatus, TrayIconStyle,
    TrustedMirrorDevice, MAX_CONFIGURABLE_IMAGE_BYTES,
};
use network::SharedState;
use rand::Rng;
use state::{now_millis, AppState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, RunEvent, State, WindowEvent,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tokio::sync::RwLock;

#[tauri::command]
async fn get_snapshot(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    Ok(state.write().await.snapshot())
}

#[tauri::command]
async fn start_pairing(state: State<'_, SharedState>) -> Result<PairingSession, String> {
    let session = PairingSession {
        code: format!("{:06}", rand::rng().random_range(0..1_000_000)),
        expires_at: now_millis() + 120_000,
    };
    state.write().await.pairing = Some(session.clone());
    Ok(session)
}

#[tauri::command]
async fn cancel_pairing(state: State<'_, SharedState>) -> Result<(), String> {
    state.write().await.pairing = None;
    Ok(())
}

#[tauri::command]
async fn pair_device(
    state: State<'_, SharedState>,
    device_id: String,
    code: String,
) -> Result<(), String> {
    network::pair_with_device(state.inner().clone(), &device_id, code.trim()).await
}

const TRAY_ICON_ID: &str = "main-tray";

fn tray_icon_image(style: TrayIconStyle) -> tauri::image::Image<'static> {
    match style {
        TrayIconStyle::White => tauri::include_image!("icons/tray-white.png"),
        TrayIconStyle::Black => tauri::include_image!("icons/tray-black.png"),
    }
}

#[tauri::command]
async fn set_sync_enabled(state: State<'_, SharedState>, enabled: bool) -> Result<(), String> {
    let mut state = state.write().await;
    state.config.sync_enabled = enabled;
    state.save()
}

#[tauri::command]
async fn set_tray_icon_style(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    style: TrayIconStyle,
) -> Result<(), String> {
    {
        let mut state = state.write().await;
        state.config.tray_icon_style = style;
        state.save()?;
    }
    if let Some(tray) = app.tray_by_id(TRAY_ICON_ID) {
        tray.set_icon(Some(tray_icon_image(style)))
            .map_err(|error| format!("切换托盘图标失败：{error}"))?;
    }
    Ok(())
}

#[tauri::command]
async fn rename_device(state: State<'_, SharedState>, name: String) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 40 {
        return Err("设备名称需为 1–40 个字符".into());
    }
    let mut state = state.write().await;
    state.config.device_name = name.to_string();
    state.save()
}

#[tauri::command]
async fn unpair_device(state: State<'_, SharedState>, device_id: String) -> Result<(), String> {
    let mut state = state.write().await;
    secrets::delete(&device_id)?;
    state.config.peers.remove(&device_id);
    state.save()
}

#[tauri::command]
async fn clear_history(state: State<'_, SharedState>) -> Result<(), String> {
    state.write().await.transfers.clear();
    Ok(())
}

#[tauri::command]
async fn set_peer_file_transfer(
    state: State<'_, SharedState>,
    device_id: String,
    enabled: bool,
) -> Result<(), String> {
    let mut state = state.write().await;
    let peer = state
        .config
        .peers
        .get_mut(&device_id)
        .ok_or_else(|| "未找到该配对设备".to_string())?;
    peer.file_transfer_enabled = enabled;
    state.save()
}

#[tauri::command]
async fn set_max_image_bytes(
    state: State<'_, SharedState>,
    max_image_bytes: u64,
) -> Result<(), String> {
    if max_image_bytes == 0 || max_image_bytes > MAX_CONFIGURABLE_IMAGE_BYTES {
        return Err("图片大小限制需在 1 B 到 512 MB 之间".into());
    }
    let mut state = state.write().await;
    state.config.max_image_bytes = max_image_bytes;
    state.save()
}

#[tauri::command]
async fn set_file_receive_dir(state: State<'_, SharedState>, path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("接收目录不能为空".into());
    }
    let dir = std::path::PathBuf::from(trimmed);
    if !dir.is_absolute() {
        return Err("请输入完整的绝对路径".into());
    }
    let dir_clone = dir.clone();
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir_clone)
            .map_err(|e| format!("无法创建或访问该目录：{e}"))?;
        if !dir_clone.is_dir() {
            return Err("指定路径不是有效文件夹".into());
        }
        let probe = dir_clone.join(format!(".lanclip-write-probe-{}", uuid::Uuid::new_v4()));
        std::fs::write(&probe, b"")
            .map_err(|e| format!("接收目录不可写：{e}"))?;
        let _ = std::fs::remove_file(probe);
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut state = state.write().await;
    state.config.file_receive_dir = Some(dir.to_string_lossy().into_owned());
    state.save()
}

#[tauri::command]
async fn send_files(state: State<'_, SharedState>, paths: Vec<String>) -> Result<(), String> {
    let path_bufs = paths
        .into_iter()
        .filter(|p| !p.trim().is_empty())
        .map(std::path::PathBuf::from)
        .collect();
    file_transfer::start_send_batches(state.inner().clone(), path_bufs).await
}

#[tauri::command]
async fn pause_file_transfer(
    state: State<'_, SharedState>,
    task_id: String,
) -> Result<(), String> {
    file_transfer::pause_task(state.inner().clone(), &task_id).await
}

#[tauri::command]
async fn resume_file_transfer(
    state: State<'_, SharedState>,
    task_id: String,
) -> Result<(), String> {
    file_transfer::resume_task(state.inner().clone(), &task_id).await
}

#[tauri::command]
async fn cancel_file_transfer(
    state: State<'_, SharedState>,
    task_id: String,
) -> Result<(), String> {
    file_transfer::cancel_task(state.inner().clone(), &task_id).await
}

#[tauri::command]
async fn clear_file_history(state: State<'_, SharedState>) -> Result<(), String> {
    state.write().await.clear_file_history();
    Ok(())
}

#[tauri::command]
fn get_system_status(app: tauri::AppHandle) -> Result<SystemStatus, String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(SystemStatus {
        platform: current_platform().into(),
        autostart_enabled: app.autolaunch().is_enabled().map_err(|e| e.to_string())?,
        firewall_ready: system::firewall_ready(&executable),
        secure_storage: secrets::is_available(),
        installed_mode: system::installed_mode(&executable),
    })
}

#[tauri::command]
fn set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<(), String> {
    if enabled {
        app.autolaunch().enable().map_err(|e| e.to_string())
    } else {
        app.autolaunch().disable().map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn repair_firewall() -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    system::request_firewall_access(&executable)
}

#[tauri::command]
fn get_mirror_status() -> Result<mirror::MirrorStatus, String> {
    mirror::status()
}

#[tauri::command]
async fn get_mirror_devices(
    state: State<'_, SharedState>,
) -> Result<Vec<MirrorDeviceView>, String> {
    let candidates = tauri::async_runtime::spawn_blocking(mirror::discover_devices)
        .await
        .map_err(|error| format!("发现安卓设备失败：{error}"))??;
    let now = now_millis();
    let mut state = state.write().await;
    let mut changed = false;
    for candidate in &candidates {
        if let Some(saved) = state.config.mirror_devices.get_mut(&candidate.device_id) {
            let endpoint_changed = saved.device_name != candidate.device_name
                || saved.last_address != candidate.address
                || saved.last_port != candidate.port;
            if endpoint_changed {
                saved.device_name = candidate.device_name.clone();
                saved.last_address = candidate.address.clone();
                saved.last_port = candidate.port;
                saved.last_seen = now;
                changed = true;
            }
        }
    }
    if changed {
        state.save()?;
    }

    let mut views = Vec::new();
    for saved in state.config.mirror_devices.values() {
        if let Some(candidate) = candidates
            .iter()
            .find(|candidate| candidate.device_id == saved.device_id)
        {
            views.push(MirrorDeviceView {
                device_id: saved.device_id.clone(),
                device_name: candidate.device_name.clone(),
                online: true,
                address: candidate.address.clone(),
                port: candidate.port,
                transport: candidate.transport.clone(),
                bound: true,
                last_seen: now,
            });
        } else {
            views.push(MirrorDeviceView {
                device_id: saved.device_id.clone(),
                device_name: saved.device_name.clone(),
                online: false,
                address: saved.last_address.clone(),
                port: saved.last_port,
                transport: if saved.last_address.is_some() {
                    "wifi".into()
                } else {
                    "usb".into()
                },
                bound: true,
                last_seen: saved.last_seen,
            });
        }
    }
    for candidate in candidates {
        if state
            .config
            .mirror_devices
            .contains_key(&candidate.device_id)
        {
            continue;
        }
        views.push(MirrorDeviceView {
            device_id: candidate.device_id,
            device_name: candidate.device_name,
            online: true,
            address: candidate.address,
            port: candidate.port,
            transport: candidate.transport,
            bound: false,
            last_seen: now,
        });
    }
    views.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then(b.bound.cmp(&a.bound))
            .then(a.device_name.cmp(&b.device_name))
    });
    Ok(views)
}

#[tauri::command]
async fn unbind_mirror_device(
    state: State<'_, SharedState>,
    device_id: String,
) -> Result<(), String> {
    let mut state = state.write().await;
    state.config.mirror_devices.remove(&device_id);
    state.save()
}

#[tauri::command]
async fn start_mirror(
    state: State<'_, SharedState>,
    device_id: Option<String>,
    address: Option<String>,
    port: Option<u16>,
    control: bool,
    mouse_mode: String,
    max_fps: Option<u16>,
    audio: Option<bool>,
    screen_off: Option<bool>,
) -> Result<(), String> {
    let max_fps = max_fps.unwrap_or(60);
    let audio = audio.unwrap_or(false);
    let screen_off = screen_off.unwrap_or(false);
    let remembered = {
        let state = state.read().await;
        device_id
            .as_deref()
            .and_then(|id| state.config.mirror_devices.get(id))
            .cloned()
    };
    let requested_address = if device_id.is_some() {
        remembered
            .as_ref()
            .and_then(|device| device.last_address.clone())
    } else {
        address
            .clone()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                remembered
                    .as_ref()
                    .and_then(|device| device.last_address.clone())
            })
    };
    let requested_port = port
        .or_else(|| remembered.as_ref().and_then(|device| device.last_port))
        .unwrap_or(5555);
    let discovery_address = requested_address.clone();
    let candidates = tauri::async_runtime::spawn_blocking(move || {
        if let Some(address) = discovery_address {
            let _ = mirror::connect_endpoint(&address, requested_port);
        }
        mirror::discover_devices()
    })
    .await
    .map_err(|error| format!("发现安卓设备失败：{error}"))?;
    let candidates = candidates.unwrap_or_default();

    let selected = if let Some(device_id) = device_id.as_deref() {
        candidates
            .iter()
            .find(|candidate| candidate.device_id == device_id)
            .cloned()
    } else if let Some(address) = address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let normalized_address = address.trim_matches(['[', ']']);
        candidates
            .iter()
            .find(|candidate| {
                candidate.address.as_deref() == Some(normalized_address)
                    && candidate.port == Some(requested_port)
            })
            .cloned()
            .or_else(|| {
                candidates
                    .iter()
                    .find(|candidate| candidate.address.as_deref() == Some(normalized_address))
                    .cloned()
            })
    } else {
        candidates
            .iter()
            .find(|candidate| candidate.transport == "usb")
            .cloned()
            .or_else(|| candidates.first().cloned())
    };

    if device_id.is_some() && selected.is_none() {
        return Err("已绑定的安卓设备当前不在线，请先连接手机并打开 USB/无线调试".into());
    }

    if let Some(candidate) = selected.as_ref() {
        mirror::start_selected(candidate, control, mouse_mode, max_fps, audio, screen_off)?;
        let now = now_millis();
        let mut state = state.write().await;
        state.config.mirror_devices.insert(
            candidate.device_id.clone(),
            TrustedMirrorDevice {
                device_id: candidate.device_id.clone(),
                device_name: candidate.device_name.clone(),
                last_address: candidate.address.clone(),
                last_port: candidate.port,
                last_seen: now,
            },
        );
        state.save()
    } else {
        mirror::start_with_fps(
            address,
            Some(requested_port),
            control,
            mouse_mode,
            max_fps,
            audio,
            screen_off,
        )
    }
}

#[tauri::command]
fn stop_mirror() -> Result<(), String> {
    mirror::stop()
}

fn current_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "unsupported"
    }
}

fn reveal_main_window(app: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let quitting = Arc::new(AtomicBool::new(false));
    let quitting_from_menu = quitting.clone();
    let quitting_from_window = quitting.clone();
    let quitting_from_app = quitting.clone();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--background"]),
        ))
        .setup(move |app| {
            let config_path = app.path().app_config_dir()?.join("config.json");
            let default_download_dir = app
                .path()
                .download_dir()
                .unwrap_or_else(|_| state::resolve_system_download_dir());
            let loaded_state = AppState::load_with_download_dir(config_path, default_download_dir)
                .map_err(|error| format!("加载安全配置失败：{error}"))?;
            let receive_dir_for_cleanup = loaded_state.resolved_file_receive_dir();
            tauri::async_runtime::spawn_blocking(move || {
                file_transfer::cleanup_stale_temp_files(&receive_dir_for_cleanup);
            });
            let initial_tray_style = loaded_state.config.tray_icon_style;
            let state = Arc::new(RwLock::new(loaded_state));
            let clipboard = Arc::new(
                SystemClipboard::new().map_err(|error| format!("初始化剪贴板失败：{error}"))?,
            );
            network::start(state.clone(), clipboard);
            app.manage(state);

            let open = MenuItem::with_id(app, "open", "打开 LanClip", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出 LanClip", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            let tray_quitting = quitting_from_menu.clone();
            TrayIconBuilder::with_id(TRAY_ICON_ID)
                .icon(tray_icon_image(initial_tray_style))
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("LanClip 局域网剪贴板")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => {
                        reveal_main_window(app);
                    }
                    "quit" => {
                        tray_quitting.store(true, Ordering::SeqCst);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    let should_open = matches!(
                        event,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    );
                    if should_open {
                        reveal_main_window(tray.app_handle());
                    }
                })
                .build(app)?;
            if std::env::args().any(|argument| argument == "--background") {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() != "main" || quitting_from_window.load(Ordering::SeqCst) {
                return;
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                #[cfg(target_os = "macos")]
                {
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            start_pairing,
            cancel_pairing,
            pair_device,
            set_sync_enabled,
            set_tray_icon_style,
            rename_device,
            unpair_device,
            clear_history,
            set_peer_file_transfer,
            set_max_image_bytes,
            set_file_receive_dir,
            send_files,
            pause_file_transfer,
            resume_file_transfer,
            cancel_file_transfer,
            clear_file_history,
            get_system_status,
            set_autostart,
            repair_firewall,
            get_mirror_status,
            get_mirror_devices,
            unbind_mirror_device,
            start_mirror,
            stop_mirror,
        ])
        .build(tauri::generate_context!())
        .expect("error while building LanClip");

    app.run(move |_app, event| match event {
        RunEvent::ExitRequested { api, .. } => {
            if !quitting_from_app.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => {
            let _ = mirror::stop();
        }
        _ => {}
    });
}
