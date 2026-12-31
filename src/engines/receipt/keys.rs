//! Pure-Rust Ed25519 key parsing, zeroization, keygen, git SHA/dirtiness helpers,
//! atomic receipt persistence, and bounded receipt reading (`<= 4/6` fan-out).

use super::types::{DsseEnvelope, KeygenOutput};
pub use crate::foundation::fs_util::write_bytes_atomic;
use crate::foundation::git_exec::{register_never_forward_env_var, safe_git_command};
use crate::foundation::text::sha256_hex;
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_STD_NO_PAD, URL_SAFE as BASE64_URL,
    URL_SAFE_NO_PAD as BASE64_URL_NO_PAD,
};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{Ordering, compiler_fence};

const MAX_RECEIPT_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB hard cap

fn zeroize_slice(bytes: &mut [u8]) {
    for slot in bytes.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

struct ZeroizeBuf(Vec<u8>);

impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (raw.as_bytes()[2 * i] as char).to_digit(16)?;
        let lo = (raw.as_bytes()[2 * i + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn decode_base64_32(raw: &str) -> Option<[u8; 32]> {
    for engine in [&BASE64_STD, &BASE64_STD_NO_PAD, &BASE64_URL, &BASE64_URL_NO_PAD] {
        if let Ok(mut decoded) = engine.decode(raw) {
            if decoded.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&decoded);
                zeroize_slice(&mut decoded);
                return Some(arr);
            }
            zeroize_slice(&mut decoded);
        }
    }
    None
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Deterministic public-key fingerprint (`ed25519:<first 16 hex of sha256(pubkey_bytes)>`).
pub fn keyid_for_verifying_key(vk: &VerifyingKey) -> String {
    let h = sha256_hex(vk.as_bytes());
    format!("ed25519:{}", &h[..16])
}

/// Parses an Ed25519 private signing key from PKCS#8 PEM, 64-char hex 32-byte seed, or 32-byte
/// base64 (standard/URL-safe, padded or unpadded; strips UTF-8 BOM). Never echoes raw secrets.
pub fn parse_signing_key(raw: &str) -> Result<SigningKey, String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("Ed25519 signing key is empty.".to_string());
    }
    if trimmed.starts_with("-----BEGIN") {
        return SigningKey::from_pkcs8_pem(trimmed)
            .map_err(|e| format!("Invalid PKCS#8 Ed25519 private key PEM: {}", e));
    }
    if let Some(mut seed) = decode_hex_32(trimmed) {
        let sk = SigningKey::from_bytes(&seed);
        zeroize_slice(&mut seed);
        return Ok(sk);
    }
    if let Some(mut seed) = decode_base64_32(trimmed) {
        let sk = SigningKey::from_bytes(&seed);
        zeroize_slice(&mut seed);
        return Ok(sk);
    }
    Err(
        "Unrecognized Ed25519 signing key format (expected PKCS#8 PEM, 64-hex seed, or 32-byte base64)."
            .to_string(),
    )
}

/// Parses an Ed25519 public verifying key from SPKI PEM, 64-char hex, or 32-byte base64.
pub fn parse_verifying_key(raw: &str) -> Result<VerifyingKey, String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("Ed25519 public verifying key is empty.".to_string());
    }
    if trimmed.starts_with("-----BEGIN") {
        return VerifyingKey::from_public_key_pem(trimmed)
            .map_err(|e| format!("Invalid SPKI Ed25519 public key PEM: {}", e));
    }
    if let Some(bytes) = decode_hex_32(trimmed) {
        return VerifyingKey::from_bytes(&bytes)
            .map_err(|e| format!("Invalid Ed25519 public key bytes: {}", e));
    }
    if let Some(bytes) = decode_base64_32(trimmed) {
        return VerifyingKey::from_bytes(&bytes)
            .map_err(|e| format!("Invalid Ed25519 public key bytes: {}", e));
    }
    Err(
        "Unrecognized Ed25519 public key format (expected SPKI PEM, 64-hex pubkey, or 32-byte base64)."
            .to_string(),
    )
}

/// Fail-fast signing-key loader invoked BEFORE executing the gate so missing/malformed keys fail
/// immediately with exit code `2` AND the active env-var name is unconditionally scrubbed.
pub fn load_signing_key_fail_fast(
    key_file: Option<&Path>,
    key_env: &str,
) -> Result<SigningKey, (String, String)> {
    let env_name = if key_env.trim().is_empty() {
        "REBUT_SIGNING_KEY"
    } else {
        key_env.trim()
    };
    register_never_forward_env_var(env_name);

    if let Some(path) = key_file {
        let raw_bytes = ZeroizeBuf(fs::read(path).map_err(|e| {
            (
                "SIGNING_KEY_MISSING".to_string(),
                format!("Failed to read signing key file `{}`: {}", path.display(), e),
            )
        })?);
        let raw_str = std::str::from_utf8(&raw_bytes.0).map_err(|_| {
            (
                "SIGNING_KEY_INVALID".to_string(),
                format!("Signing key file `{}` is not valid UTF-8.", path.display()),
            )
        })?;
        return parse_signing_key(raw_str).map_err(|msg| ("SIGNING_KEY_INVALID".to_string(), msg));
    }

    let raw_bytes = ZeroizeBuf(
        std::env::var(env_name)
            .map_err(|_| {
                (
                    "SIGNING_KEY_MISSING".to_string(),
                    format!(
                        "Signing key environment variable `{}` is not set (or pass `--signing-key-file`).",
                        env_name
                    ),
                )
            })?
            .into_bytes(),
    );
    let raw_str = std::str::from_utf8(&raw_bytes.0).unwrap_or("");
    if raw_str.trim().is_empty() {
        return Err((
            "SIGNING_KEY_MISSING".to_string(),
            format!("Signing key environment variable `{}` is empty.", env_name),
        ));
    }
    parse_signing_key(raw_str).map_err(|msg| ("SIGNING_KEY_INVALID".to_string(), msg))
}

pub(super) fn is_hex_commit_sha(s: &str) -> bool {
    s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub(super) fn git_head_commit_sha(repo_path: &Path, isolate_parent: bool) -> Option<String> {
    let mut cmd = safe_git_command(repo_path);
    if isolate_parent {
        cmd.env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        if let Some(parent) = repo_path.parent() {
            cmd.env("GIT_CEILING_DIRECTORIES", parent);
        }
    }
    let out = cmd
        .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if is_hex_commit_sha(&sha) {
        Some(sha)
    } else {
        None
    }
}

/// Fail-CLOSED git worktree dirtiness check: returns `true` (dirty) if `git status` fails.
pub(super) fn is_git_worktree_dirty(repo_path: &Path, isolate_parent: bool) -> bool {
    let mut cmd = safe_git_command(repo_path);
    if isolate_parent {
        cmd.env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        if let Some(parent) = repo_path.parent() {
            cmd.env("GIT_CEILING_DIRECTORIES", parent);
        }
    }
    let Ok(out) = cmd
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    !String::from_utf8_lossy(&out.stdout).trim().is_empty()
}

pub(super) fn read_bounded_receipt_file(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| {
        format!(
            "Failed to read receipt file `{}`: {}",
            path.display(),
            e
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "Receipt path `{}` is not a regular file.",
            path.display()
        ));
    }
    if meta.len() > MAX_RECEIPT_FILE_BYTES {
        return Err(format!(
            "Receipt file `{}` exceeds {} byte limit.",
            path.display(),
            MAX_RECEIPT_FILE_BYTES
        ));
    }
    let f = File::open(path).map_err(|e| {
        format!(
            "Failed to read receipt file `{}`: {}",
            path.display(),
            e
        )
    })?;
    let mut buf = Vec::new();
    f.take(MAX_RECEIPT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            format!(
                "Failed to read receipt file `{}`: {}",
                path.display(),
                e
            )
        })?;
    if (buf.len() as u64) > MAX_RECEIPT_FILE_BYTES {
        return Err(format!(
            "Receipt file `{}` exceeded {} byte read cap.",
            path.display(),
            MAX_RECEIPT_FILE_BYTES
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        format!(
            "Receipt file `{}` is not valid UTF-8 text.",
            path.display()
        )
    })
}

/// Atomically writes a signed DSSE receipt JSON file to `out_path` (NEVER touching `.rebut/`!).
pub fn write_receipt_atomic(out_path: &Path, envelope: &DsseEnvelope) -> Result<(), String> {
    let mut payload_bytes = serde_json::to_vec_pretty(envelope)
        .map_err(|e| format!("Failed to serialize DSSE receipt: {}", e))?;
    payload_bytes.push(b'\n');
    write_bytes_atomic(out_path, &payload_bytes, false)
}

fn precheck_key_dest(path: &Path, force: bool) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write key through symlink `{}`.",
                path.display()
            ));
        }
        if !force {
            return Err(format!(
                "Key file `{}` already exists (pass `--force` to overwrite).",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Generates a fresh Ed25519 keypair (`pem` PKCS#8+SPKI or `hex`) using `OsRng`.
pub fn generate_ed25519_keypair(
    format: &str,
    out_private: Option<&Path>,
    out_public: Option<&Path>,
    force: bool,
) -> Result<KeygenOutput, String> {
    let fmt = format.trim().to_ascii_lowercase();
    if !matches!(fmt.as_str(), "pem" | "hex") {
        return Err(format!(
            "Invalid keygen format {:?}: expected `pem` or `hex`.",
            format
        ));
    }
    if let Some(p) = out_private {
        precheck_key_dest(p, force)?;
    }
    if let Some(p) = out_public {
        precheck_key_dest(p, force)?;
    }

    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let kid = keyid_for_verifying_key(&vk);

    let (priv_buf, pub_str) = if fmt == "pem" {
        let priv_pem_z = sk
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("Failed to encode PKCS#8 PEM: {}", e))?;
        let pub_pem = vk
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| format!("Failed to encode SPKI PEM: {}", e))?;
        (ZeroizeBuf(priv_pem_z.as_bytes().to_vec()), pub_pem)
    } else {
        let mut raw_sk = sk.to_bytes();
        let hex_line = format!("{}\n", encode_hex(&raw_sk));
        zeroize_slice(&mut raw_sk);
        (
            ZeroizeBuf(hex_line.into_bytes()),
            format!("{}\n", encode_hex(vk.as_bytes())),
        )
    };

    if let Some(p) = out_private {
        write_bytes_atomic(p, &priv_buf.0, true)?;
    }
    if let Some(p) = out_public {
        write_bytes_atomic(p, pub_str.as_bytes(), false)?;
    }

    Ok(KeygenOutput {
        format: fmt,
        keyid: kid,
        private_key_path: out_private.map(|p| p.display().to_string()),
        public_key_path: out_public.map(|p| p.display().to_string()),
        private_key: if out_private.is_none() {
            Some(String::from_utf8_lossy(&priv_buf.0).trim().to_string())
        } else {
            None
        },
        public_key: if out_public.is_none() {
            Some(pub_str.trim().to_string())
        } else {
            None
        },
    })
}
