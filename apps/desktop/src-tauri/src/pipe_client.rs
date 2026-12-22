use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::ptr::{null, null_mut};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

type HmacSha256 = Hmac<Sha256>;

pub const PROTOCOL_VERSION: &str = "arei-pipe-v1";
const MAX_FRAME_BYTES: usize = 1_048_576;

pub fn csprng_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buf.as_mut_ptr(),
            len as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed (status=0x{status:08x})"));
    }
    Ok(buf)
}

pub fn csprng_hex(num_bytes: usize) -> Result<String, String> {
    Ok(hex::encode(csprng_bytes(num_bytes)?))
}

pub fn current_owner_sid_string() -> Result<String, String> {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(format!("OpenProcessToken failed: {}", GetLastError()));
        }
        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return Err("GetTokenInformation size query failed".to_string());
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return Err(format!("GetTokenInformation failed: {}", GetLastError()));
        }
        CloseHandle(token);
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_wstr: *mut u16 = null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) == 0 {
            return Err(format!("ConvertSidToStringSidW failed: {}", GetLastError()));
        }
        let mut len = 0usize;
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_wstr, len);
        let sid_str = String::from_utf16_lossy(slice);
        LocalFree(sid_wstr as *mut _);
        Ok(sid_str)
    }
}

pub fn default_pipe_name() -> Result<String, String> {
    Ok(format!(r"\\.\pipe\arei-core-{}", current_owner_sid_string()?))
}

pub fn hmac_raw(key: &[u8], msg: &str) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key length valid");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_hex(key: &[u8], msg: &str) -> String {
    hex::encode(hmac_raw(key, msg))
}

pub fn ct_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn canonical_headers_json(headers: &BTreeMap<String, String>) -> String {
    let mut pairs: Vec<[String; 2]> = headers
        .iter()
        .map(|(k, v)| [k.to_lowercase(), v.clone()])
        .collect();
    pairs.sort();
    serde_json::to_string(&pairs).unwrap_or_else(|_| "[]".to_string())
}

pub fn compute_client_proof(
    bootstrap_secret: &[u8],
    pipe_name: &str,
    server_nonce: &str,
    client_nonce: &str,
    client_pid: u32,
) -> String {
    let msg = format!(
        "arei-pipe-client-v1|{pipe_name}|{server_nonce}|{client_nonce}|{client_pid}"
    );
    hmac_hex(bootstrap_secret, &msg)
}

pub fn compute_server_proof(
    bootstrap_secret: &[u8],
    pipe_name: &str,
    client_nonce: &str,
    server_nonce: &str,
    session_id: &str,
) -> String {
    let msg = format!(
        "arei-pipe-server-v1|{pipe_name}|{client_nonce}|{server_nonce}|{session_id}"
    );
    hmac_hex(bootstrap_secret, &msg)
}

pub fn derive_session_key(
    bootstrap_secret: &[u8],
    server_nonce: &str,
    client_nonce: &str,
    session_id: &str,
) -> Vec<u8> {
    let msg = format!("arei-pipe-session-key-v1|{server_nonce}|{client_nonce}|{session_id}");
    hmac_raw(bootstrap_secret, &msg)
}

pub fn compute_request_mac(
    session_key: &[u8],
    session_id: &str,
    seq: u64,
    ts_ms: i64,
    nonce: &str,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body_b64: &str,
) -> String {
    let msg = format!(
        "arei-req-v1|{session_id}|{seq}|{ts_ms}|{nonce}|{}|{path}|{}|{body_b64}",
        method.to_uppercase(),
        canonical_headers_json(headers)
    );
    hmac_hex(session_key, &msg)
}

pub fn compute_response_mac(
    session_key: &[u8],
    session_id: &str,
    seq: u64,
    status_code: u16,
    headers: &BTreeMap<String, String>,
    body_b64: &str,
) -> String {
    let msg = format!(
        "arei-resp-v1|{session_id}|{seq}|{status_code}|{}|{body_b64}",
        canonical_headers_json(headers)
    );
    hmac_hex(session_key, &msg)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn read_frame(pipe: &mut File) -> Result<Value, String> {
    let mut hdr = [0u8; 4];
    pipe.read_exact(&mut hdr)
        .map_err(|e| format!("Named Pipe read closed or failed: {e}"))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("Invalid pipe frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    pipe.read_exact(&mut payload)
        .map_err(|e| format!("Named Pipe payload read failed: {e}"))?;
    serde_json::from_slice(&payload).map_err(|e| format!("Invalid pipe JSON: {e}"))
}

fn write_frame(pipe: &mut File, val: &Value) -> Result<(), String> {
    let payload = serde_json::to_vec(val).map_err(|e| format!("Serialize frame failed: {e}"))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(format!("Frame length out of bounds: {}", payload.len()));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    let mut combined = Vec::with_capacity(4 + payload.len());
    combined.extend_from_slice(&len_bytes);
    combined.extend_from_slice(&payload);

    pipe.write_all(&combined)
        .and_then(|_| pipe.flush())
        .map_err(|e| format!("Named Pipe WriteFile failed: {e}"))
}

pub struct AuthenticatedPipeSession {
    pipe: File,
    pub session_id: String,
    session_key: Vec<u8>,
    seq: u64,
}

impl AuthenticatedPipeSession {
    pub fn connect(pipe_name: &str, bootstrap_secret: &[u8]) -> Result<Self, String> {
        let wide = to_wide_null(pipe_name);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(format!("CreateFileW failed for '{pipe_name}' (win32={err})"));
        }
        let mut pipe = unsafe { File::from_raw_handle(raw as _) };

        let challenge = read_frame(&mut pipe)?;
        if challenge.get("type").and_then(|v| v.as_str()) == Some("error") {
            let code = challenge.get("error_code").and_then(|v| v.as_str()).unwrap_or("Error");
            let detail = challenge.get("detail").and_then(|v| v.as_str()).unwrap_or("Rejected");
            return Err(format!("{code}: {detail}"));
        }
        if challenge.get("type").and_then(|v| v.as_str()) != Some("challenge")
            || challenge.get("protocol").and_then(|v| v.as_str()) != Some(PROTOCOL_VERSION)
        {
            return Err("Invalid pipe handshake challenge".to_string());
        }
        let server_nonce = challenge
            .get("server_nonce")
            .and_then(|v| v.as_str())
            .ok_or("Missing server_nonce")?;
        let client_nonce = csprng_hex(32)?;
        let client_pid = std::process::id();
        let client_proof = compute_client_proof(
            bootstrap_secret,
            pipe_name,
            server_nonce,
            &client_nonce,
            client_pid,
        );
        write_frame(
            &mut pipe,
            &json!({
                "type": "auth_proof",
                "client_nonce": client_nonce,
                "client_proof": client_proof,
            }),
        )?;

        let ack = read_frame(&mut pipe)?;
        if ack.get("type").and_then(|v| v.as_str()) == Some("error") {
            let code = ack.get("error_code").and_then(|v| v.as_str()).unwrap_or("AuthError");
            let detail = ack.get("detail").and_then(|v| v.as_str()).unwrap_or("Rejected");
            return Err(format!("{code}: {detail}"));
        }
        if ack.get("type").and_then(|v| v.as_str()) != Some("auth_ok") {
            return Err("Expected auth_ok frame".to_string());
        }
        let session_id = ack
            .get("session_id")
            .and_then(|v| v.as_str())
            .ok_or("Missing session_id")?
            .to_string();
        let server_proof = ack
            .get("server_proof")
            .and_then(|v| v.as_str())
            .ok_or("Missing server_proof")?;
        let expected_server_proof = compute_server_proof(
            bootstrap_secret,
            pipe_name,
            &client_nonce,
            server_nonce,
            &session_id,
        );
        if !ct_eq_hex(&expected_server_proof, server_proof) {
            return Err("Mutual handshake failed: invalid server_proof".to_string());
        }
        let session_key =
            derive_session_key(bootstrap_secret, server_nonce, &client_nonce, &session_id);
        Ok(Self {
            pipe,
            session_id,
            session_key,
            seq: 0,
        })
    }

    pub fn request_json(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        self.seq += 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_millis() as i64;
        let nonce = csprng_hex(16)?;
        let mut headers = BTreeMap::new();
        let body_bytes = if let Some(val) = body {
            headers.insert("content-type".to_string(), "application/json".to_string());
            serde_json::to_vec(val).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        let body_b64 = if body_bytes.is_empty() {
            String::new()
        } else {
            B64.encode(&body_bytes)
        };
        let mac = compute_request_mac(
            &self.session_key,
            &self.session_id,
            self.seq,
            ts_ms,
            &nonce,
            method,
            path,
            &headers,
            &body_b64,
        );
        write_frame(
            &mut self.pipe,
            &json!({
                "type": "request",
                "session_id": self.session_id,
                "seq": self.seq,
                "timestamp_ms": ts_ms,
                "nonce": nonce,
                "method": method.to_uppercase(),
                "path": path,
                "headers": headers,
                "body_b64": body_b64,
                "mac": mac,
            }),
        )?;

        let resp = read_frame(&mut self.pipe)?;
        if resp.get("type").and_then(|v| v.as_str()) == Some("error") {
            let code = resp.get("error_code").and_then(|v| v.as_str()).unwrap_or("PipeError");
            let detail = resp.get("detail").and_then(|v| v.as_str()).unwrap_or("Transport error");
            return Err(format!("{code}: {detail}"));
        }
        if resp.get("type").and_then(|v| v.as_str()) != Some("response") {
            return Err("Expected response frame".to_string());
        }
        let status_code = resp.get("status_code").and_then(|v| v.as_u64()).unwrap_or(500) as u16;
        let r_b64 = resp.get("body_b64").and_then(|v| v.as_str()).unwrap_or("");
        let r_mac = resp.get("mac").and_then(|v| v.as_str()).unwrap_or("");
        let mut r_headers = BTreeMap::new();
        if let Some(map) = resp.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in map {
                if let Some(sv) = v.as_str() {
                    r_headers.insert(k.clone(), sv.to_string());
                }
            }
        }
        let expected_mac = compute_response_mac(
            &self.session_key,
            &self.session_id,
            self.seq,
            status_code,
            &r_headers,
            r_b64,
        );
        if !ct_eq_hex(&expected_mac, r_mac) {
            return Err("Response MAC verification failed".to_string());
        }
        let decoded = if r_b64.is_empty() {
            Vec::new()
        } else {
            B64.decode(r_b64).map_err(|e| format!("Invalid response b64: {e}"))?
        };
        let parsed: Value = if decoded.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&decoded).unwrap_or_else(|_| {
                json!({"raw": String::from_utf8_lossy(&decoded).to_string()})
            })
        };
        Ok((status_code, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_headers_and_hmac_vectors() {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("X-B".to_string(), "2".to_string());
        hdrs.insert("Content-Type".to_string(), "application/json".to_string());
        assert_eq!(
            canonical_headers_json(&hdrs),
            r#"[["content-type","application/json"],["x-b","2"]]"#
        );

        let key = b"0123456789abcdef0123456789abcdef";
        let proof = compute_client_proof(key, r"\\.\pipe\test", "sn", "cn", 4242);
        assert_eq!(proof.len(), 64);
        assert!(ct_eq_hex(&proof, &proof));

        let sid = current_owner_sid_string().expect("owner sid readable on Windows");
        assert!(sid.starts_with("S-1-5-"));
    }
}
