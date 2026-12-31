//! FFI Bindings for Cross-Platform Integration
//!
//! Provides C-compatible FFI bindings for integrating with other languages.
//! All functions are designed to be safe and prevent memory corruption.

use std::cell::RefCell;
use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::ptr;
use std::slice;
use zeroize::Zeroize;

use crate::crypto::{CryptoHandler, SecureRandom, KEY_LENGTH};
use crate::error::ProtocolError;
use crate::Config;

/// Opaque handle to a secure context
pub type SibnaContext = c_void;

/// Opaque handle to a session
pub type SibnaSession = c_void;

/// Opaque handle to a group
pub type SibnaGroup = c_void;

/// Result codes for FFI operations
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SibnaResult {
    /// Success
    Ok = 0,
    /// Invalid argument
    InvalidArgument = 1,
    /// Invalid key
    InvalidKey = 2,
    /// Encryption failed
    EncryptionFailed = 3,
    /// Decryption failed
    DecryptionFailed = 4,
    /// Out of memory
    OutOfMemory = 5,
    /// Invalid state
    InvalidState = 6,
    /// Session not found
    SessionNotFound = 7,
    /// Key not found
    KeyNotFound = 8,
    /// Rate limit exceeded
    RateLimitExceeded = 9,
    /// Internal error
    InternalError = 10,
    /// Buffer too small
    BufferTooSmall = 11,
    /// Invalid ciphertext
    InvalidCiphertext = 12,
    /// Authentication failed
    AuthenticationFailed = 13,
}

/// FFI-safe byte buffer
#[repr(C)]
pub struct ByteBuffer {
    /// Pointer to data
    pub data: *mut u8,
    /// Length of data
    pub len: usize,
    /// Capacity of buffer
    pub capacity: usize,
}

impl ByteBuffer {
    /// Create a new byte buffer
    pub fn new(data: Vec<u8>) -> Self {
        let mut data = data;
        let len = data.len();
        let capacity = data.capacity();
        let ptr = data.as_mut_ptr();
        std::mem::forget(data);

        Self {
            data: ptr,
            len,
            capacity,
        }
    }

    /// Create an empty buffer
    pub fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }

    /// Convert to Vec<u8> (consumes the buffer — caller must NOT call `free` afterwards)
    ///
    /// # Safety
    /// Caller must ensure the buffer was created with `ByteBuffer::new` and has not been freed.
    /// After this call, the buffer's `data` pointer is set to null, so `free` is a no-op.
    pub unsafe fn to_vec(&mut self) -> Vec<u8> {
        if self.data.is_null() || self.len > self.capacity {
            // Corrupt/foreign buffer (len > capacity): refuse to reconstruct
            // a Vec from inconsistent parts (would be UB).
            self.data = ptr::null_mut();
            self.len = 0;
            self.capacity = 0;
            return Vec::new();
        }
        let data = self.data;
        let len = self.len;
        let capacity = self.capacity;
        self.data = ptr::null_mut();
        self.len = 0;
        self.capacity = 0;
        Vec::from_raw_parts(data, len, capacity)
    }

    /// Free the buffer
    ///
    /// # Safety
    /// This function must only be called with a valid pointer returned by this allocator.
    /// The pointer must not be used after calling this function.
    /// The pointer must not be freed twice.
    /// The allocator must be the same one that allocated the buffer.
    pub unsafe fn free(&mut self) {
        if !self.data.is_null() && self.len <= self.capacity {
            // Zeroize before freeing
            let slice = slice::from_raw_parts_mut(self.data, self.len);
            slice.zeroize();

            let _ = Vec::from_raw_parts(self.data, self.len, self.capacity);
            self.data = ptr::null_mut();
            self.len = 0;
            self.capacity = 0;
        }
    }
}

// Thread-local last error storage
thread_local! {
    static LAST_ERROR: RefCell<String> = RefCell::new(String::new());
}

/// Set the thread-local last error message (internal use)
fn set_last_error(msg: &str) {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = msg.to_string();
    });
}

/// Maximum allowed password length (4 KiB)
const MAX_PASSWORD_LEN: usize = 4096;

/// Hard cap for any caller-supplied input slice crossing the FFI boundary.
/// Prevents a bogus huge length from causing out-of-bounds reads or
/// multi-gigabyte allocations inside the core.
pub(crate) const MAX_FFI_INPUT: usize = 16 * 1024 * 1024;

/// Build a shared slice from a raw pointer only after validating:
/// non-null (when len > 0), len ≤ cap, and pointer+len does not overflow
/// isize::MAX. Returns None on any violation (caller maps to
/// `SibnaResult::InvalidArgument`). This is the ONLY way FFI entry points
/// in this module may materialize caller slices.
pub(crate) unsafe fn ffi_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > MAX_FFI_INPUT {
        return None;
    }
    let end = (ptr as usize).checked_add(len)?;
    if end > isize::MAX as usize {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Mutable variant of [`ffi_slice`] for caller-supplied output buffers.
pub(crate) unsafe fn ffi_slice_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() || len > MAX_FFI_INPUT {
        return None;
    }
    let end = (ptr as usize).checked_add(len)?;
    if end > isize::MAX as usize {
        return None;
    }
    Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

/// Create a new secure context
///
/// # Safety
/// Caller must ensure that `context` is a valid pointer to a `*mut SibnaContext`.
/// If `password_len > 0`, `password` must be a valid pointer to at least `password_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_context_create(
    password: *const u8,
    password_len: usize,
    context: *mut *mut SibnaContext,
) -> SibnaResult {
    // Check context pointer
    if context.is_null() {
        set_last_error("context pointer is null");
        return SibnaResult::InvalidArgument;
    }

    // Validate password length
    if password_len > MAX_PASSWORD_LEN {
        set_last_error("password too long");
        return SibnaResult::InvalidArgument;
    }

    // Create password slice with bounds checking
    let password_slice = if password.is_null() || password_len == 0 {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(password, password_len) })
    };

    let config = Config::default();

    match crate::SecureContext::new(config, password_slice) {
        Ok(ctx) => {
            let ctx_ptr = Box::into_raw(Box::new(ctx));
            unsafe {
                *context = ctx_ptr as *mut _;
            }
            SibnaResult::Ok
        }
        Err(e) => {
            set_last_error(&e.to_string());
            SibnaResult::InternalError
        }
    }
}

/// Destroy a secure context
///
/// # Safety
/// Caller must ensure `context` is a valid pointer created by `sibna_context_create`.
#[no_mangle]
pub unsafe extern "C" fn sibna_context_destroy(context: *mut SibnaContext) {
    if !context.is_null() {
        unsafe {
            let _ = Box::from_raw(context as *mut crate::SecureContext);
        }
    }
}

/// Set the device link credentials for a child device
///
/// # Safety
/// Caller must ensure:
/// - `context` is a valid pointer created by `sibna_context_create`.
/// - `root_key` points to at least 32 bytes of valid data.
/// - `signature` points to at least 64 bytes of valid data.
#[no_mangle]
pub unsafe extern "C" fn sibna_context_set_device_link(
    context: *mut SibnaContext,
    device_id: u32,
    root_key: *const u8,
    signature: *const u8,
) -> SibnaResult {
    if context.is_null() || root_key.is_null() || signature.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };

    // Copy root key (32 bytes) – caller must guarantee buffer size
    let mut root_arr = [0u8; 32];
    unsafe {
        std::ptr::copy_nonoverlapping(root_key, root_arr.as_mut_ptr(), 32);
    }

    // Copy signature (64 bytes) – caller must guarantee buffer size
    let mut sig_arr = [0u8; 64];
    unsafe {
        std::ptr::copy_nonoverlapping(signature, sig_arr.as_mut_ptr(), 64);
    }

    match ctx.set_device_link(device_id, &root_arr, &sig_arr) {
        Ok(_) => SibnaResult::Ok,
        Err(e) => {
            set_last_error(&e.to_string());
            SibnaResult::InternalError
        }
    }
}

/// Get protocol version
///
/// # Arguments
/// * `version` - Output buffer for version string
/// * `version_len` - Length of output buffer
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `version` must be null or point to a writable buffer of at least
/// `version_len` bytes, valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn sibna_version(version: *mut c_char, version_len: usize) -> SibnaResult {
    if version.is_null() {
        set_last_error("version buffer is null");
        return SibnaResult::InvalidArgument;
    }

    let version_str = crate::VERSION;
    let version_cstr = match CString::new(version_str) {
        Ok(s) => s,
        Err(_) => {
            set_last_error("failed to create CString from version");
            return SibnaResult::InternalError;
        }
    };

    let version_bytes = version_cstr.as_bytes_with_nul();

    if version_bytes.len() > version_len {
        set_last_error("version buffer too small");
        return SibnaResult::BufferTooSmall;
    }

    unsafe {
        ptr::copy_nonoverlapping(
            version_bytes.as_ptr() as *const c_char,
            version,
            version_bytes.len(),
        );
    }

    SibnaResult::Ok
}

/// Encrypt data
///
/// # Arguments
/// * `key` - 32-byte encryption key
/// * `plaintext` - Data to encrypt
/// * `plaintext_len` - Length of plaintext
/// * `associated_data` - Additional authenticated data (can be null)
/// * `ad_len` - Length of associated data
/// * `ciphertext` - Output buffer for ciphertext
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `key` must point to 32 readable bytes; `plaintext` to `plaintext_len`
/// readable bytes; `associated_data` to `ad_len` readable bytes (or null
/// when `ad_len == 0`); `ciphertext` must point to a writable `ByteBuffer`.
/// All buffers must remain valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn sibna_encrypt(
    key: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    ciphertext: *mut ByteBuffer,
) -> SibnaResult {
    // Panic containment: never unwind across the C ABI.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        sibna_encrypt_inner(
            key,
            plaintext,
            plaintext_len,
            associated_data,
            ad_len,
            ciphertext,
        )
    })) {
        Ok(r) => r,
        Err(_) => {
            set_last_error("internal panic caught at FFI boundary");
            SibnaResult::InternalError
        }
    }
}

unsafe fn sibna_encrypt_inner(
    key: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    ciphertext: *mut ByteBuffer,
) -> SibnaResult {
    if key.is_null() || plaintext.is_null() || ciphertext.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let key_slice = match unsafe { ffi_slice(key, KEY_LENGTH) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid key pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };
    let plaintext_slice = match unsafe { ffi_slice(plaintext, plaintext_len) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid plaintext pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };
    let ad_slice = match unsafe { ffi_slice(associated_data, ad_len) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid associated_data pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };

    let handler = match CryptoHandler::new(key_slice) {
        Ok(h) => h,
        Err(e) => {
            set_last_error(&e.to_string());
            return SibnaResult::InvalidKey;
        }
    };

    match handler.encrypt(plaintext_slice, ad_slice) {
        Ok(ct) => {
            unsafe {
                *ciphertext = ByteBuffer::new(ct);
            }
            SibnaResult::Ok
        }
        Err(e) => {
            set_last_error(&e.to_string());
            SibnaResult::EncryptionFailed
        }
    }
}

/// Decrypt data
///
/// # Arguments
/// * `key` - 32-byte encryption key
/// * `ciphertext` - Data to decrypt
/// * `ciphertext_len` - Length of ciphertext
/// * `associated_data` - Additional authenticated data (can be null)
/// * `ad_len` - Length of associated data
/// * `plaintext` - Output buffer for plaintext
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `key` must point to 32 readable bytes; `ciphertext` to
/// `ciphertext_len` readable bytes; `associated_data` to `ad_len`
/// readable bytes (or null when `ad_len == 0`); `plaintext` must point
/// to a writable `ByteBuffer`. All buffers must remain valid for the
/// duration of the call.
#[no_mangle]
pub unsafe extern "C" fn sibna_decrypt(
    key: *const u8,
    ciphertext: *const u8,
    ciphertext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    plaintext: *mut ByteBuffer,
) -> SibnaResult {
    // Panic containment: never unwind across the C ABI.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        sibna_decrypt_inner(
            key,
            ciphertext,
            ciphertext_len,
            associated_data,
            ad_len,
            plaintext,
        )
    })) {
        Ok(r) => r,
        Err(_) => {
            set_last_error("internal panic caught at FFI boundary");
            SibnaResult::InternalError
        }
    }
}

unsafe fn sibna_decrypt_inner(
    key: *const u8,
    ciphertext: *const u8,
    ciphertext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    plaintext: *mut ByteBuffer,
) -> SibnaResult {
    if key.is_null() || ciphertext.is_null() || plaintext.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let key_slice = match unsafe { ffi_slice(key, KEY_LENGTH) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid key pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };
    let ciphertext_slice = match unsafe { ffi_slice(ciphertext, ciphertext_len) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid ciphertext pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };
    let ad_slice = match unsafe { ffi_slice(associated_data, ad_len) } {
        Some(s) => s,
        None => {
            set_last_error("Invalid associated_data pointer/length");
            return SibnaResult::InvalidArgument;
        }
    };

    let handler = match CryptoHandler::new(key_slice) {
        Ok(h) => h,
        Err(e) => {
            set_last_error(&e.to_string());
            return SibnaResult::InvalidKey;
        }
    };

    match handler.decrypt(ciphertext_slice, ad_slice) {
        Ok(pt) => {
            unsafe {
                *plaintext = ByteBuffer::new(pt);
            }
            SibnaResult::Ok
        }
        Err(crate::crypto::CryptoError::AuthenticationFailed) => {
            set_last_error("Authentication failed");
            SibnaResult::AuthenticationFailed
        }
        Err(e) => {
            set_last_error(&e.to_string());
            SibnaResult::DecryptionFailed
        }
    }
}

/// Generate random bytes
///
/// # Arguments
/// * `len` - Number of bytes to generate
/// * `output` - Output buffer
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `output` must point to a writable buffer of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_random_bytes(len: usize, output: *mut u8) -> SibnaResult {
    if output.is_null() {
        set_last_error("output buffer is null");
        return SibnaResult::InvalidArgument;
    }
    const MAX_RANDOM_LEN: usize = 1024 * 1024; // 1 MB
    if len == 0 || len > MAX_RANDOM_LEN {
        set_last_error("invalid random length");
        return SibnaResult::InvalidArgument;
    }

    let mut rng = match SecureRandom::new() {
        Ok(r) => r,
        Err(e) => {
            set_last_error(&e.to_string());
            return SibnaResult::InternalError;
        }
    };

    let output_slice = match unsafe { ffi_slice_mut(output, len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    rng.fill_bytes(output_slice);

    SibnaResult::Ok
}

/// Generate a 32-byte encryption key
///
/// # Arguments
/// * `key` - Output buffer for key (must be 32 bytes)
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `key` must point to a writable buffer of at least 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_generate_key(key: *mut u8) -> SibnaResult {
    if key.is_null() {
        set_last_error("key buffer is null");
        return SibnaResult::InvalidArgument;
    }

    let mut rng = match SecureRandom::new() {
        Ok(r) => r,
        Err(e) => {
            set_last_error(&e.to_string());
            return SibnaResult::InternalError;
        }
    };

    let key_slice = match unsafe { ffi_slice_mut(key, KEY_LENGTH) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    rng.fill_bytes(key_slice);

    SibnaResult::Ok
}

/// Free a byte buffer
///
/// # Arguments
/// * `buffer` - Buffer to free
///
/// # Safety
/// `buffer` must be null or point to a valid `ByteBuffer` previously
/// produced by this library (e.g. via `sibna_encrypt`). The buffer must
/// not be used after this call, and must not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn sibna_free_buffer(buffer: *mut ByteBuffer) {
    if !buffer.is_null() {
        unsafe {
            (*buffer).free();
        }
    }
}

/// Get the last error message
///
/// # Arguments
/// * `buffer` - Output buffer for error message
/// * `buffer_len` - Length of output buffer
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `buffer` must point to a writable buffer of at least `buffer_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_last_error(buffer: *mut c_char, buffer_len: usize) -> SibnaResult {
    let error_msg_owned = LAST_ERROR.with(|e| {
        let s = e.borrow();
        if s.is_empty() {
            "No error\0".to_string()
        } else {
            format!("{}\0", s)
        }
    });
    let error_msg = error_msg_owned.as_str();

    if buffer.is_null() {
        return SibnaResult::InvalidArgument;
    }

    if error_msg.len() > buffer_len {
        return SibnaResult::BufferTooSmall;
    }

    unsafe {
        ptr::copy_nonoverlapping(error_msg.as_ptr() as *const c_char, buffer, error_msg.len());
    }

    SibnaResult::Ok
}

/// Create a new session
///
/// # Arguments
/// * `context` - Secure context handle
/// * `peer_id` - Peer identifier
/// * `peer_id_len` - Length of peer ID
/// * `session` - Output session handle
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`; `peer_id`
/// must point to `peer_id_len` readable bytes; `session` must point to a
/// writable `*mut SibnaSession`.
#[no_mangle]
pub unsafe extern "C" fn sibna_session_create(
    context: *mut SibnaContext,
    peer_id: *const u8,
    peer_id_len: usize,
    session: *mut *mut SibnaSession,
) -> SibnaResult {
    if context.is_null() || peer_id.is_null() || session.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    if peer_id_len == 0 || peer_id_len > 256 {
        set_last_error("Invalid peer_id length");
        return SibnaResult::InvalidArgument;
    }
    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };
    let peer_id_slice = match unsafe { ffi_slice(peer_id, peer_id_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };

    match ctx.create_session(peer_id_slice) {
        Ok(handle) => {
            let session_ptr = Box::into_raw(Box::new(handle));
            unsafe {
                *session = session_ptr as *mut _;
            }
            SibnaResult::Ok
        }
        Err(e) => map_error(e),
    }
}

/// Destroy a session
///
/// # Arguments
/// * `session` - Session handle to destroy
///
/// # Safety
/// `session` must be null or a valid handle returned by
/// `sibna_session_create`. The handle must not be used after this call
/// and must not be destroyed twice.
#[no_mangle]
pub unsafe extern "C" fn sibna_session_destroy(session: *mut SibnaSession) {
    if !session.is_null() {
        unsafe {
            let _ = Box::from_raw(session as *mut crate::SessionHandle);
        }
    }
}

/// Map ProtocolError to SibnaResult and set last error
fn map_error(error: ProtocolError) -> SibnaResult {
    let msg = error.to_string();
    set_last_error(&msg);
    match error {
        ProtocolError::InvalidArgument => SibnaResult::InvalidArgument,
        ProtocolError::InvalidKeyLength | ProtocolError::InvalidKey => SibnaResult::InvalidKey,
        ProtocolError::EncryptionFailed => SibnaResult::EncryptionFailed,
        ProtocolError::DecryptionFailed => SibnaResult::DecryptionFailed,
        ProtocolError::OutOfMemory => SibnaResult::OutOfMemory,
        ProtocolError::InvalidState => SibnaResult::InvalidState,
        ProtocolError::SessionNotFound => SibnaResult::SessionNotFound,
        ProtocolError::KeyNotFound => SibnaResult::KeyNotFound,
        ProtocolError::RateLimitExceeded => SibnaResult::RateLimitExceeded,
        ProtocolError::InvalidCiphertext => SibnaResult::InvalidCiphertext,
        ProtocolError::AuthenticationFailed => SibnaResult::AuthenticationFailed,
        _ => SibnaResult::InternalError,
    }
}

// ============================================================
// Identity & Prekey Bundle Functions
// ============================================================

/// Generate identity keypair (Ed25519 + X25519)
///
/// On success, fills `ed25519_pub_out` (32 bytes) with the Ed25519 public key
/// and `x25519_pub_out` (32 bytes) with the X25519 DH public key.
/// These should be registered as the user's identity on the prekey server.
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `ed25519_pub_out` and `x25519_pub_out` must each point to writable
/// buffers of at least 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_generate_identity(
    context: *mut SibnaContext,
    ed25519_pub_out: *mut u8,
    x25519_pub_out: *mut u8,
) -> SibnaResult {
    if context.is_null() || ed25519_pub_out.is_null() || x25519_pub_out.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };

    match ctx.generate_identity() {
        Ok(keypair) => {
            unsafe {
                ptr::copy_nonoverlapping(keypair.ed25519_public.as_ptr(), ed25519_pub_out, 32);
                ptr::copy_nonoverlapping(keypair.x25519_public.as_ptr(), x25519_pub_out, 32);
            }
            SibnaResult::Ok
        }
        Err(e) => map_error(e),
    }
}

/// Generate a prekey bundle from the context's keystore.
///
/// The bundle is serialized using the `PreKeyBundle::to_bytes()` format
/// and written to `bundle_out`.
///
/// # Returns
/// `SibnaResult::Ok` on success, `SibnaResult::KeyNotFound` if no identity or signed prekey.
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `bundle_out` must point to a writable `ByteBuffer`.
#[no_mangle]
pub unsafe extern "C" fn sibna_generate_prekey_bundle(
    context: *mut SibnaContext,
    bundle_out: *mut ByteBuffer,
) -> SibnaResult {
    if context.is_null() || bundle_out.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };
    let keystore = ctx.keystore.read();

    let bytes = match keystore.generate_prekey_bundle_bytes() {
        Ok(b) => b,
        Err(e) => return map_error(e),
    };

    drop(keystore);

    unsafe {
        *bundle_out = ByteBuffer::new(bytes);
    }
    SibnaResult::Ok
}

/// Perform X3DH handshake using a peer's prekey bundle.
///
/// `bundle_bytes` / `bundle_len` — serialized `PreKeyBundle`
/// `peer_id` / `peer_id_len` — opaque peer identifier (used as session key)
/// `initiator` — non-zero if we are initiating the handshake
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `bundle_bytes` must point to `bundle_len` readable bytes and
/// `peer_id` to `peer_id_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_perform_handshake(
    context: *mut SibnaContext,
    bundle_bytes: *const u8,
    bundle_len: usize,
    peer_id: *const u8,
    peer_id_len: usize,
    initiator: u8,
) -> SibnaResult {
    if context.is_null() || bundle_bytes.is_null() || peer_id.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    const MAX_BUNDLE_LEN: usize = 8 * 1024; // 8 KB hard ceiling
    if bundle_len == 0 || bundle_len > MAX_BUNDLE_LEN || peer_id_len == 0 || peer_id_len > 256 {
        set_last_error("Invalid buffer length");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };
    let bundle_slice = match unsafe { ffi_slice(bundle_bytes, bundle_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let peer_id_slice = match unsafe { ffi_slice(peer_id, peer_id_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };

    let bundle = match crate::handshake::PreKeyBundle::from_bytes(bundle_slice) {
        Ok(b) => b,
        Err(e) => return map_error(e),
    };

    if let Err(e) = bundle.validate() {
        return map_error(e);
    }

    let is_initiator = initiator != 0;
    let role = if is_initiator {
        crate::handshake::HandshakeRole::Initiator
    } else {
        crate::handshake::HandshakeRole::Responder
    };

    let peer_ik: Option<&[u8]> = Some(&bundle.identity_key);
    let peer_spk: Option<&[u8]> = Some(&bundle.signed_prekey);
    let peer_opk: Option<&[u8]> = bundle.onetime_prekey.as_ref().map(|k| k.as_ref());

    // Extract the Ed25519 signature on the signed prekey from the validated bundle.
    // bundle.validate() already checked this signature above, but we pass it explicitly
    // to perform_handshake so the core verifies it independently as well.
    let spk_sig: Option<[u8; 64]> = Some(bundle.signature);

    match ctx.perform_handshake(
        peer_id_slice,
        role,
        peer_ik,
        peer_spk,
        spk_sig.as_ref(),
        peer_opk,
        None,
        None,
    ) {
        Ok(_) => SibnaResult::Ok,
        Err(e) => map_error(e),
    }
}

/// Encrypt a message through a Double Ratchet session.
///
/// `session_id` / `session_id_len` — the peer ID used in `sibna_session_create`
/// `plaintext` / `plaintext_len` — data to encrypt (must be ≥ 1 byte)
/// `associated_data` / `ad_len` — optional AAD (pass NULL / 0 for none)
/// `ciphertext_out` — receives the allocated ciphertext buffer; caller must free with `sibna_free_buffer`
///
/// # Returns
/// `SibnaResult::Ok` on success
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `session_id`/`plaintext`/`associated_data` must point to
/// `session_id_len`/`plaintext_len`/`ad_len` readable bytes
/// (`associated_data` may be null when `ad_len == 0`);
/// `ciphertext_out` must point to a writable `ByteBuffer`.
#[no_mangle]
pub unsafe extern "C" fn sibna_session_encrypt(
    context: *mut SibnaContext,
    session_id: *const u8,
    session_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    ciphertext_out: *mut ByteBuffer,
) -> SibnaResult {
    // Panic containment: never unwind across the C ABI.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        sibna_session_encrypt_inner(
            context,
            session_id,
            session_id_len,
            plaintext,
            plaintext_len,
            associated_data,
            ad_len,
            ciphertext_out,
        )
    })) {
        Ok(r) => r,
        Err(_) => {
            set_last_error("internal panic caught at FFI boundary");
            SibnaResult::InternalError
        }
    }
}

unsafe fn sibna_session_encrypt_inner(
    context: *mut SibnaContext,
    session_id: *const u8,
    session_id_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    ciphertext_out: *mut ByteBuffer,
) -> SibnaResult {
    if context.is_null() || session_id.is_null() || plaintext.is_null() || ciphertext_out.is_null()
    {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    if session_id_len == 0 || session_id_len > 256 {
        set_last_error("Invalid session_id length");
        return SibnaResult::InvalidArgument;
    }
    if plaintext_len == 0 {
        set_last_error("Plaintext must not be empty");
        return SibnaResult::InvalidArgument;
    }

    if plaintext_len > 10 * 1024 * 1024 {
        set_last_error("Plaintext too large");
        return SibnaResult::InvalidArgument;
    }
    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };
    let session_id_slice = match unsafe { ffi_slice(session_id, session_id_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let plaintext_slice = match unsafe { ffi_slice(plaintext, plaintext_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let ad_slice: Option<&[u8]> = if associated_data.is_null() || ad_len == 0 {
        None
    } else {
        match unsafe { ffi_slice(associated_data, ad_len) } {
            Some(s) => Some(s),
            None => return SibnaResult::InvalidArgument,
        }
    };

    match ctx.encrypt_message(session_id_slice, plaintext_slice, ad_slice) {
        Ok(ct) => {
            unsafe {
                *ciphertext_out = ByteBuffer::new(ct);
            }
            SibnaResult::Ok
        }
        Err(e) => map_error(e),
    }
}

/// Decrypt a message through a Double Ratchet session.
///
/// # Returns
/// `SibnaResult::Ok` on success, `SibnaResult::AuthenticationFailed` on tampered data,
/// `SibnaResult::SessionNotFound` if the session does not exist.
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `session_id`/`ciphertext`/`associated_data` must point to
/// `session_id_len`/`ciphertext_len`/`ad_len` readable bytes
/// (`associated_data` may be null when `ad_len == 0`);
/// `plaintext_out` must point to a writable `ByteBuffer`.
#[no_mangle]
pub unsafe extern "C" fn sibna_session_decrypt(
    context: *mut SibnaContext,
    session_id: *const u8,
    session_id_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    plaintext_out: *mut ByteBuffer,
) -> SibnaResult {
    // Panic containment: never unwind across the C ABI.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        sibna_session_decrypt_inner(
            context,
            session_id,
            session_id_len,
            ciphertext,
            ciphertext_len,
            associated_data,
            ad_len,
            plaintext_out,
        )
    })) {
        Ok(r) => r,
        Err(_) => {
            set_last_error("internal panic caught at FFI boundary");
            SibnaResult::InternalError
        }
    }
}

unsafe fn sibna_session_decrypt_inner(
    context: *mut SibnaContext,
    session_id: *const u8,
    session_id_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    associated_data: *const u8,
    ad_len: usize,
    plaintext_out: *mut ByteBuffer,
) -> SibnaResult {
    if context.is_null() || session_id.is_null() || ciphertext.is_null() || plaintext_out.is_null()
    {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    if session_id_len == 0 || session_id_len > 256 {
        set_last_error("Invalid session_id length");
        return SibnaResult::InvalidArgument;
    }
    if ciphertext_len < 29 {
        set_last_error("Ciphertext too short");
        return SibnaResult::InvalidCiphertext;
    }

    if ciphertext_len > 10 * 1024 * 1024 + 4096 {
        set_last_error("Ciphertext too large");
        return SibnaResult::InvalidArgument;
    }
    let ctx = unsafe { &mut *(context as *mut crate::SecureContext) };
    let session_id_slice = match unsafe { ffi_slice(session_id, session_id_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let ciphertext_slice = match unsafe { ffi_slice(ciphertext, ciphertext_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let ad_slice: Option<&[u8]> = if associated_data.is_null() || ad_len == 0 {
        None
    } else {
        match unsafe { ffi_slice(associated_data, ad_len) } {
            Some(s) => Some(s),
            None => return SibnaResult::InvalidArgument,
        }
    };

    match ctx.decrypt_message(session_id_slice, ciphertext_slice, ad_slice) {
        Ok(pt) => {
            unsafe {
                *plaintext_out = ByteBuffer::new(pt);
            }
            SibnaResult::Ok
        }
        Err(e) => map_error(e),
    }
}

/// Sign `data` with the context's Ed25519 identity key.
///
/// `signature_out` must point to a 64-byte buffer.
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `data` must point to `data_len` readable bytes; `signature_out`
/// must point to a writable buffer of at least 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_identity_sign(
    context: *mut SibnaContext,
    data: *const u8,
    data_len: usize,
    signature_out: *mut u8,
) -> SibnaResult {
    if context.is_null() || data.is_null() || signature_out.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    if data_len == 0 {
        set_last_error("data_len must be > 0");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &*(context as *const crate::SecureContext) };
    let data_slice = match unsafe { ffi_slice(data, data_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };

    let keypair = match ctx.get_identity() {
        Ok(kp) => kp,
        Err(e) => return map_error(e),
    };

    match keypair.sign(data_slice) {
        Ok(sig) => {
            unsafe {
                ptr::copy_nonoverlapping(sig.as_ptr(), signature_out, 64);
            }
            SibnaResult::Ok
        }
        Err(e) => map_error(e),
    }
}

/// Verify an Ed25519 signature against a 32-byte public key.
///
/// `ed25519_pub` — 32-byte public key.
/// `signature`   — 64-byte signature.
///
/// Returns `SibnaResult::Ok` if valid, `SibnaResult::AuthenticationFailed` if not.
///
/// # Safety
/// `ed25519_pub` must point to 32 readable bytes, `data` to `data_len`
/// readable bytes, and `signature` to 64 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sibna_identity_verify(
    ed25519_pub: *const u8,
    data: *const u8,
    data_len: usize,
    signature: *const u8,
) -> SibnaResult {
    if ed25519_pub.is_null() || data.is_null() || signature.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }

    let pub_bytes = match unsafe { ffi_slice(ed25519_pub, 32) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let data_slice = match unsafe { ffi_slice(data, data_len) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let sig_bytes = match unsafe { ffi_slice(signature, 64) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };

    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let key_arr: [u8; 32] = match pub_bytes.try_into() {
        Ok(a) => a,
        Err(_) => {
            set_last_error("Invalid public key length");
            return SibnaResult::InvalidArgument;
        }
    };
    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => {
            set_last_error("Invalid signature length");
            return SibnaResult::InvalidArgument;
        }
    };

    let vk = match VerifyingKey::from_bytes(&key_arr) {
        Ok(k) => k,
        Err(_) => {
            set_last_error("Invalid Ed25519 public key");
            return SibnaResult::InvalidArgument;
        }
    };

    match vk.verify(data_slice, &Signature::from_bytes(&sig_arr)) {
        Ok(_) => SibnaResult::Ok,
        Err(_) => SibnaResult::AuthenticationFailed,
    }
}

/// Release resources associated with a `SibnaContext` identity.
///
/// Currently a no-op because identity state is owned by the context.
/// Provided for API symmetry with future handle-based identity APIs.
///
/// # Safety
/// `_context` may be null or any value; it is ignored.
#[no_mangle]
pub unsafe extern "C" fn sibna_identity_destroy(_context: *mut SibnaContext) {}

/// Create a group session with the given 32-byte `group_id`.
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `group_id` must point to 32 readable bytes (`group_id_len` must be 32).
#[no_mangle]
pub unsafe extern "C" fn sibna_group_create(
    context: *mut SibnaContext,
    group_id: *const u8,
    group_id_len: usize,
) -> SibnaResult {
    if context.is_null() || group_id.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    if group_id_len != 32 {
        set_last_error("group_id must be 32 bytes");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &*(context as *const crate::SecureContext) };
    let id_slice = match unsafe { ffi_slice(group_id, 32) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let mut id_arr = [0u8; 32];
    id_arr.copy_from_slice(id_slice);

    match ctx.create_group(id_arr) {
        Ok(_) => SibnaResult::Ok,
        Err(e) => map_error(e),
    }
}

/// Remove a group session from the context.
///
/// # Safety
/// `context` must be a valid handle from `sibna_context_create`;
/// `group_id` must point to 32 readable bytes (`group_id_len` must be 32).
#[no_mangle]
pub unsafe extern "C" fn sibna_group_destroy(
    context: *mut SibnaContext,
    group_id: *const u8,
    group_id_len: usize,
) -> SibnaResult {
    if context.is_null() || group_id.is_null() {
        set_last_error("Null pointer argument");
        return SibnaResult::InvalidArgument;
    }
    if group_id_len != 32 {
        set_last_error("group_id must be 32 bytes");
        return SibnaResult::InvalidArgument;
    }

    let ctx = unsafe { &*(context as *const crate::SecureContext) };
    let id_slice = match unsafe { ffi_slice(group_id, 32) } {
        Some(s) => s,
        None => return SibnaResult::InvalidArgument,
    };
    let mut id_arr = [0u8; 32];
    id_arr.copy_from_slice(id_slice);

    ctx.groups.write().leave_group(&id_arr);
    SibnaResult::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_byte_buffer() {
        let data = vec![1, 2, 3, 4, 5];
        let mut buffer = ByteBuffer::new(data);

        assert_eq!(buffer.len, 5);
        assert!(!buffer.data.is_null());

        unsafe {
            buffer.free();
        }
    }

    #[test]
    fn test_generate_key() {
        let mut key = [0u8; 32];
        let result = unsafe { sibna_generate_key(key.as_mut_ptr()) };

        assert_eq!(result, SibnaResult::Ok);
        assert!(!key.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_encrypt_decrypt() {
        let mut key = [0x42u8; 32];
        // Make key valid (not all same byte)
        key[0] = 0x41;

        let plaintext = b"Hello, World!";
        let mut ciphertext = ByteBuffer::empty();

        let result = unsafe {
            sibna_encrypt(
                key.as_ptr(),
                plaintext.as_ptr(),
                plaintext.len(),
                ptr::null(),
                0,
                &mut ciphertext,
            )
        };

        assert_eq!(result, SibnaResult::Ok);
        assert!(!ciphertext.data.is_null());

        let mut decrypted = ByteBuffer::empty();
        let result = unsafe {
            sibna_decrypt(
                key.as_ptr(),
                ciphertext.data,
                ciphertext.len,
                ptr::null(),
                0,
                &mut decrypted,
            )
        };

        assert_eq!(result, SibnaResult::Ok);

        unsafe {
            let decrypted_vec = decrypted.to_vec();
            assert_eq!(decrypted_vec, plaintext);

            ciphertext.free();
            // `decrypted` is now null/empty; `free` is a safe no-op.
            decrypted.free();
        }
    }

    #[test]
    fn test_ffi_rejects_null_and_oversized_inputs() {
        // Null key/plaintext/output must be rejected, not dereferenced.
        let mut out = ByteBuffer::empty();
        assert_eq!(
            unsafe { sibna_encrypt(ptr::null(), b"x".as_ptr(), 1, ptr::null(), 0, &mut out) },
            SibnaResult::InvalidArgument
        );
        assert_eq!(
            unsafe { sibna_decrypt(ptr::null(), b"x".as_ptr(), 1, ptr::null(), 0, &mut out) },
            SibnaResult::InvalidArgument
        );
        // Oversized length (above the FFI cap) must be rejected before any
        // slice is formed from the tiny real buffer.
        let key = [0x42u8; 32];
        let tiny = [0u8; 4];
        assert_eq!(
            unsafe {
                sibna_encrypt(
                    key.as_ptr(),
                    tiny.as_ptr(),
                    MAX_FFI_INPUT + 1,
                    ptr::null(),
                    0,
                    &mut out,
                )
            },
            SibnaResult::InvalidArgument
        );
        // Destroy/free with null are safe no-ops.
        unsafe {
            sibna_context_destroy(ptr::null_mut());
            sibna_session_destroy(ptr::null_mut());
            sibna_free_buffer(ptr::null_mut());
        }
        assert_eq!(
            unsafe { sibna_random_bytes(16, ptr::null_mut()) },
            SibnaResult::InvalidArgument
        );
        assert_eq!(
            unsafe { sibna_identity_verify(ptr::null(), b"data".as_ptr(), 4, ptr::null()) },
            SibnaResult::InvalidArgument
        );
    }

    #[test]
    fn test_random_bytes() {
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];

        unsafe { sibna_random_bytes(32, buf1.as_mut_ptr()) };
        unsafe { sibna_random_bytes(32, buf2.as_mut_ptr()) };

        assert_ne!(buf1, buf2);
    }
}
