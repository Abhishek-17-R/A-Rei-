use crate::pipe_client::{csprng_bytes, default_pipe_name, AuthenticatedPipeSession};
use serde::Serialize;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Serialize, Clone)]
pub struct HostRuntimeInfo {
    pub pipe_name: String,
    pub desktop_exe_path: String,
    pub allowed_exe_enforced: bool,
    pub bootstrap_secret_in_webview: bool,
    pub daemon_running: bool,
    pub active_hotkey: String,
    pub hotkey_conflict_banner: Option<String>,
}

pub struct CoreHostManager {
    bootstrap_secret: Vec<u8>,
    pipe_name: String,
    desktop_exe: String,
    child: Mutex<Option<Child>>,
    session: Mutex<Option<AuthenticatedPipeSession>>,
    pub active_hotkey: Mutex<String>,
    pub hotkey_conflict_banner: Mutex<Option<String>>,
}

impl CoreHostManager {
    pub fn new() -> Result<Self, String> {
        let bootstrap_secret = csprng_bytes(32)?;
        let pipe_name = default_pipe_name()?;
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Failed resolving current_exe: {e}"))?
            .to_string_lossy()
            .to_string();
        Ok(Self {
            bootstrap_secret,
            pipe_name,
            desktop_exe: exe_path,
            child: Mutex::new(None),
            session: Mutex::new(None),
            active_hotkey: Mutex::new("Ctrl+Alt+F12".to_string()),
            hotkey_conflict_banner: Mutex::new(None),
        })
    }

    fn resolve_core_python() -> Result<(PathBuf, Option<PathBuf>), String> {
        if let Ok(custom) = std::env::var("AREI_CORE_PYTHON") {
            let p = PathBuf::from(custom);
            if p.exists() {
                let data = std::env::var("AREI_DATA_DIR").ok().map(PathBuf::from);
                return Ok((p, data));
            }
        }
        // Check install_root layout (<exe_dir>/core/.venv/Scripts/python.exe) & walk up workspace root
        if let Ok(exe) = std::env::current_exe() {
            let mut cur: Option<&Path> = exe.parent();
            while let Some(dir) = cur {
                let candidate = dir.join("core").join(".venv").join("Scripts").join("python.exe");
                if candidate.exists() {
                    return Ok((candidate, None));
                }
                cur = dir.parent();
            }
        }
        let dev_fallback = PathBuf::from(r"C:\Projects\A-Rei\core\.venv\Scripts\python.exe");
        if dev_fallback.exists() {
            return Ok((dev_fallback, None));
        }
        Err("Unable to locate Core Python runtime (core/.venv/Scripts/python.exe).".to_string())
    }

    pub fn ensure_started(&self) -> Result<(), String> {
        let mut child_guard = self.child.lock().map_err(|e| e.to_string())?;
        let alive = match child_guard.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if alive {
            return Ok(());
        }

        let (py_exe, custom_data_dir) = Self::resolve_core_python()?;
        let mut cmd = Command::new(&py_exe);
        cmd.arg("-m")
            .arg("arei_core.runtime.daemon")
            .arg("--pipe-name")
            .arg(&self.pipe_name)
            .arg("--allowed-exe")
            .arg(&self.desktop_exe);
        if let Some(d) = custom_data_dir {
            cmd.arg("--data-dir").arg(d);
        }
        // Pass bootstrap secret strictly to child env (never logged, never passed to WebView)
        cmd.env("AREI_PIPE_BOOTSTRAP_HEX", hex::encode(&self.bootstrap_secret))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        let mut spawned = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning areid daemon: {e}"))?;

        if let Some(stdout) = spawned.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                line.clear();
                if Instant::now() > deadline {
                    let _ = spawned.kill();
                    return Err("Timed out waiting for areid Named Pipe readiness".to_string());
                }
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = spawned.kill();
                        return Err("areid daemon exited unexpectedly before ready".to_string());
                    }
                    Ok(_) => {
                        if line.contains("\"ready\"") {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = spawned.kill();
                        return Err(format!("Failed reading areid readiness: {e}"));
                    }
                }
            }
        }
        *child_guard = Some(spawned);
        Ok(())
    }

    pub fn runtime_info(&self) -> HostRuntimeInfo {
        let daemon_running = self
            .child
            .lock()
            .ok()
            .and_then(|mut g| g.as_mut().map(|c| matches!(c.try_wait(), Ok(None))))
            .unwrap_or(false);
        HostRuntimeInfo {
            pipe_name: self.pipe_name.clone(),
            desktop_exe_path: self.desktop_exe.clone(),
            allowed_exe_enforced: true,
            bootstrap_secret_in_webview: false,
            daemon_running,
            active_hotkey: self
                .active_hotkey
                .lock()
                .map(|s| s.clone())
                .unwrap_or_default(),
            hotkey_conflict_banner: self
                .hotkey_conflict_banner
                .lock()
                .ok()
                .and_then(|s| s.clone()),
        }
    }

    pub fn request_core(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        self.ensure_started()?;
        let mut sess_guard = self.session.lock().map_err(|e| e.to_string())?;
        if sess_guard.is_none() {
            *sess_guard = Some(AuthenticatedPipeSession::connect(
                &self.pipe_name,
                &self.bootstrap_secret,
            )?);
        }
        let first_attempt = sess_guard
            .as_mut()
            .unwrap()
            .request_json(method, path, body);

        let (status, payload) = match first_attempt {
            Ok(res) => res,
            Err(err)
                if err.contains("SessionExpiredError")
                    || err.contains("Named Pipe read closed")
                    || err.contains("WriteFile failed") =>
            {
                // Session was revoked (e.g. post E-Stop/Recovery) or closed; re-handshake once cleanly
                *sess_guard = Some(AuthenticatedPipeSession::connect(
                    &self.pipe_name,
                    &self.bootstrap_secret,
                )?);
                sess_guard
                    .as_mut()
                    .unwrap()
                    .request_json(method, path, body)?
            }
            Err(e) => return Err(e),
        };

        if status >= 400 {
            return Err(format!("CORE_HTTP_{status}:{}", payload));
        }
        Ok(payload)
    }

    pub fn shutdown(&self) {
        if let Ok(mut sg) = self.session.lock() {
            *sg = None;
        }
        if let Ok(mut cg) = self.child.lock() {
            if let Some(mut c) = cg.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

impl Drop for CoreHostManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe_client::csprng_hex;

    #[test]
    fn test_rust_pipe_client_interop_with_python_areid() {
        let Ok((py_exe, _)) = CoreHostManager::resolve_core_python() else {
            return;
        };
        let sid = crate::pipe_client::current_owner_sid_string().expect("owner sid");
        let uniq = csprng_hex(6).expect("rng");
        let pipe_name = format!(r"\\.\pipe\arei-rust-test-{sid}-{uniq}");
        let vault_prefix = format!("A-Rei-RustTest-{uniq}:");
        let tmp_dir = std::env::temp_dir().join(format!("arei-rust-e2e-{uniq}"));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let bootstrap = csprng_bytes(32).expect("bootstrap");
        let current_exe = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .to_string();

        let mut cmd = Command::new(py_exe);
        cmd.arg("-m")
            .arg("arei_core.runtime.daemon")
            .arg("--data-dir")
            .arg(&tmp_dir)
            .arg("--pipe-name")
            .arg(&pipe_name)
            .arg("--vault-prefix")
            .arg(&vault_prefix)
            .arg("--allowed-exe")
            .arg(&current_exe)
            .env("AREI_PIPE_BOOTSTRAP_HEX", hex::encode(&bootstrap))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);

        let mut child = cmd.spawn().expect("spawn areid");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line).expect("read ready");
        assert!(ready_line.contains("\"ready\""), "unexpected ready: {ready_line}");

        let res = (|| -> Result<(), String> {
            let mut sess = AuthenticatedPipeSession::connect(&pipe_name, &bootstrap)?;
            let (status, health) = sess.request_json("GET", "/v1/health", None)?;
            assert_eq!(status, 200);
            assert_eq!(health.get("status").and_then(|v| v.as_str()), Some("ok"));
            Ok(())
        })();

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        res.expect("Rust <-> Python Named Pipe interop failed");
    }
}
