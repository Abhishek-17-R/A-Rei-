mod core_host;
mod pipe_client;

use core_host::{CoreHostManager, HostRuntimeInfo};
use serde_json::{json, Value};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, State,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

#[tauri::command]
fn host_runtime_info(host: State<'_, CoreHostManager>) -> HostRuntimeInfo {
    host.runtime_info()
}

#[tauri::command]
fn core_health(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("GET", "/v1/health", None)
}

#[tauri::command]
fn onboarding_begin(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("POST", "/v1/onboarding/recovery/begin", None)
}

#[tauri::command]
fn onboarding_complete(
    host: State<'_, CoreHostManager>,
    reentered_recovery_key: String,
    offline_acknowledged: bool,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        "/v1/onboarding/recovery/complete",
        Some(&json!({
            "reentered_recovery_key": reentered_recovery_key,
            "offline_acknowledged": offline_acknowledged,
        })),
    )
}

#[tauri::command]
fn recovery_execute(
    host: State<'_, CoreHostManager>,
    recovery_key: String,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        "/v1/recovery/execute",
        Some(&json!({ "recovery_key": recovery_key })),
    )
}

#[tauri::command]
fn send_chat(
    host: State<'_, CoreHostManager>,
    messages: Value,
    route: String,
    local_model_id: String,
    privacy_mode: String,
    incognito: bool,
    confirmation_id: Option<String>,
    step_up_verified: bool,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        "/v1/chat",
        Some(&json!({
            "messages": messages,
            "route": route,
            "local_model_id": local_model_id,
            "privacy_mode": privacy_mode,
            "incognito": incognito,
            "confirmation_id": confirmation_id,
            "step_up_verified": step_up_verified,
        })),
    )
}

#[tauri::command]
fn list_pending_approvals(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("GET", "/v1/approvals/pending", None)
}

#[tauri::command]
fn decide_approval(
    host: State<'_, CoreHostManager>,
    challenge_id: String,
    approve: bool,
    step_up_verified: bool,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        &format!("/v1/approvals/{challenge_id}/decide"),
        Some(&json!({
            "approve": approve,
            "step_up_verified": step_up_verified,
        })),
    )
}

#[tauri::command]
fn trigger_step_up(host: State<'_, CoreHostManager>, reason: String) -> Result<Value, String> {
    host.request_core("POST", "/v1/auth/step-up", Some(&json!({ "reason": reason })))
}

#[tauri::command]
fn provider_status(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("GET", "/v1/providers/status", None)
}

#[tauri::command]
fn set_provider_key(
    host: State<'_, CoreHostManager>,
    provider_id: String,
    api_key: String,
    confirmation_id: Option<String>,
    step_up_verified: bool,
) -> Result<Value, String> {
    // Dispatched directly over Owner-SID Named Pipe to DPAPI Credential Manager; never stored in WebView.
    host.request_core(
        "POST",
        "/v1/providers/key",
        Some(&json!({
            "provider_id": provider_id,
            "api_key": api_key,
            "confirmation_id": confirmation_id,
            "step_up_verified": step_up_verified,
        })),
    )
}

#[tauri::command]
fn delete_provider_key(
    host: State<'_, CoreHostManager>,
    provider_id: String,
) -> Result<Value, String> {
    host.request_core("DELETE", &format!("/v1/providers/key/{provider_id}"), None)
}

#[tauri::command]
fn unload_local_model(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("POST", "/v1/models/unload", None)
}

#[tauri::command]
fn get_usage(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("GET", "/v1/usage", None)
}

#[tauri::command]
fn get_audit_recent(host: State<'_, CoreHostManager>, limit: Option<u32>) -> Result<Value, String> {
    let lim = limit.unwrap_or(25);
    host.request_core("GET", &format!("/v1/audit/recent?limit={lim}"), None)
}

#[tauri::command]
fn verify_audit(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("POST", "/v1/audit/verify", None)
}

#[tauri::command]
fn trigger_estop(
    host: State<'_, CoreHostManager>,
    reason: Option<String>,
    during_r3_r4: Option<bool>,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        "/v1/estop/trigger",
        Some(&json!({
            "reason": reason.unwrap_or_else(|| "Owner triggered Emergency Stop".to_string()),
            "during_r3_r4": during_r3_r4.unwrap_or(false),
        })),
    )
}

#[tauri::command]
fn get_estop_status(host: State<'_, CoreHostManager>) -> Result<Value, String> {
    host.request_core("GET", "/v1/estop/status", None)
}

#[tauri::command]
fn resume_estop(
    host: State<'_, CoreHostManager>,
    owner_confirmed_ui: bool,
    step_up_verified: bool,
) -> Result<Value, String> {
    host.request_core(
        "POST",
        "/v1/estop/resume",
        Some(&json!({
            "owner_confirmed_ui": owner_confirmed_ui,
            "step_up_verified": step_up_verified,
        })),
    )
}

fn dispatch_estop_from_host(app: &AppHandle, source: &str) {
    let host = app.state::<CoreHostManager>();
    let _ = app.emit("arei://estop-requested", json!({ "source": source }));
    let res = host.request_core(
        "POST",
        "/v1/estop/trigger",
        Some(&json!({ "reason": format!("Owner Emergency Stop ({source})"), "during_r3_r4": false })),
    );
    match res {
        Ok(payload) => {
            let _ = app.emit("arei://estop-updated", payload);
        }
        Err(e) => {
            let _ = app.emit("arei://estop-error", json!({ "error": e }));
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let host = CoreHostManager::new().expect("Failed to initialize Windows Pipe host");
    tauri::Builder::default()
        .manage(host)
        .plugin(tauri_plugin_opener::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        dispatch_estop_from_host(app, "GlobalHotkey");
                    }
                })
                .build(),
        )
        .setup(|app| {
            // Startup Global Hotkey conflict detection (D-05: Primary Ctrl+Alt+F12, Fallback Ctrl+Alt+F11)
            let gs = app.global_shortcut();
            let host = app.state::<CoreHostManager>();
            if gs.register("CommandOrControl+Alt+F12").is_err() {
                if gs.register("CommandOrControl+Alt+F11").is_ok() {
                    if let Ok(mut hk) = host.active_hotkey.lock() {
                        *hk = "Ctrl+Alt+F11 (Fallback)".to_string();
                    }
                    if let Ok(mut bn) = host.hotkey_conflict_banner.lock() {
                        *bn = Some(
                            "Primary hotkey Ctrl+Alt+F12 is claimed by another application; activated fallback Ctrl+Alt+F11."
                                .to_string(),
                        );
                    }
                } else if let Ok(mut bn) = host.hotkey_conflict_banner.lock() {
                    *bn = Some(
                        "Both Ctrl+Alt+F12 and Ctrl+Alt+F11 are occupied; use the Header or System Tray E-Stop button."
                            .to_string(),
                    );
                }
            }

            // Visible System Tray Emergency Stop control (D-05)
            let estop_item =
                MenuItem::with_id(app, "tray_estop", "EMERGENCY STOP (Ctrl+Alt+F12)", true, None::<&str>)?;
            let show_item = MenuItem::with_id(app, "tray_show", "Show A-Rei", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "tray_quit", "Quit A-Rei", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&estop_item, &show_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("A-Rei — Personal AI System");
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder
                .on_menu_event(|app_handle, event| match event.id().as_ref() {
                    "tray_estop" => dispatch_estop_from_host(app_handle, "SystemTray"),
                    "tray_show" => {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "tray_quit" => {
                        app_handle.state::<CoreHostManager>().shutdown();
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            host_runtime_info,
            core_health,
            onboarding_begin,
            onboarding_complete,
            recovery_execute,
            send_chat,
            list_pending_approvals,
            decide_approval,
            trigger_step_up,
            provider_status,
            set_provider_key,
            delete_provider_key,
            unload_local_model,
            get_usage,
            get_audit_recent,
            verify_audit,
            trigger_estop,
            get_estop_status,
            resume_estop,
        ])
        .run(tauri::generate_context!())
        .expect("error while running A-Rei desktop application");
}
